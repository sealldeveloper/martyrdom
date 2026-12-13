# Windows Download Origin technique

`org.postmortem.windows.download-origin` is a read-only
`postmortem.plugin/v1` file technique for Windows `Zone.Identifier`
alternate data streams (Mark-of-the-Web). Its executable is
`postmortem-windows-download-origin` and its only artifact type is
`os.download_origin`.

The worker parses the allowlisted `[ZoneTransfer]` fields `ZoneId`,
`AppZoneId`, `HostUrl`, `ReferrerUrl`, and
`LastWriterPackageFamilyName`. It does not fetch, resolve, ping, or otherwise
contact any URL. The manifest declares `network: false`, and every artifact
also records `networkAccessed: false`.

## Semantic output and parent relationship

One valid stream produces one `os.download_origin` artifact. The stable fields
for API/UI integration are:

- `attributes.zoneId`, `zoneIdRaw`, and `zoneName`;
- `attributes.appZoneId` and optional numeric `appZoneIdNumber`;
- secret-safe structured `attributes.hostUrl` and `referrerUrl`;
- `attributes.lastWriterPackageFamilyName`;
- `attributes.parentEvidence.relationship = "download_origin_of"` with
  `path` and/or `objectId` for the downloaded parent file;
- `attributes.fieldProvenance` with every occurrence and the exact selected
  source byte range; and
- `provenance.sourceObjectId` for the staged ADS/sidecar object itself.

`parentEvidence` deliberately distinguishes the stream object from its parent
file. The coordinator should supply `parent_object_id` and
`parent_source_path`. When the logical path ends in `:Zone.Identifier` or
`.Zone.Identifier`, the parent path can be derived exactly; an object ID is
never guessed. Duplicate INI fields use normal last-value semantics, emit a
warning, and retain all occurrence locations.

## URL redaction contract

URLs are attacker-controlled evidence and may contain credentials, signed
links, session identifiers, fragments, local paths, or personal data. Raw
`HostUrl` and `ReferrerUrl` values are therefore **never emitted**. Each URL
object contains:

- a SHA-256 of the decoded exact value and its UTF-8 byte length;
- parse status and scheme;
- hostname, explicit port, and origin when a hierarchical URL has a host;
- a display string containing only the origin and literal redaction markers;
- booleans recording whether userinfo, path, query, and fragment components
  were redacted.

All userinfo, path values, query names and values, and fragment values are
removed unconditionally. Invalid URLs are represented only by a fingerprint,
length, and `[redacted-invalid-url]`; warnings never echo the value.
Unrecognized INI keys are ignored. This is stricter than trying to recognize a
finite list of secret query-parameter names.

The artifact is marked `private` because even a hostname, package family name,
or evidence path can reveal user activity.

## Exact provenance and timestamps

UTF-8 (with or without BOM), UTF-16LE, and UTF-16BE are supported. Every
selected value records exact source byte offset/length, line byte range, line
number, canonical source field, occurrence count, and selection rule. UTF-16
locations remain byte locations in the original encoded stream.

`Zone.Identifier` does not itself contain a trustworthy download timestamp, so
the worker never invents one from file staging times. If the coordinator has
independently acquired timestamp metadata, it may provide:

```json
"timestamps": {
  "downloaded": {
    "raw": "133485408000000000",
    "epoch": "windows-filetime",
    "unit": "100ns",
    "precision": "100ns",
    "timezone": "UTC"
  },
  "modified": {
    "raw": "2024-01-01T10:30:00+10:00",
    "normalizedUtc": "2024-01-01T00:30:00Z"
  }
}
```

The allowlisted names are `downloaded`, `created`, `modified`, `accessed`, and
`changed`. Raw values are retained as strings. Valid RFC 3339, Windows FILETIME
(`epoch: windows-filetime`, `unit: 100ns`), and Unix second/millisecond/
microsecond/nanosecond values receive a normalized nanosecond UTC projection.
Each timestamp records `inputMetadata` provenance. Only an explicitly supplied
`downloaded` timestamp becomes the artifact's top-level timestamp.

## Path-aware selection and ADS staging contract

The manifest selects only bounded, case-insensitive logical paths ending in
`:Zone.Identifier` or `.Zone.Identifier`. A file whose exact basename is
`Zone.Identifier` is accepted by the manifest only within two levels of an
explicitly selected source root. Content validation then requires a
`[ZoneTransfer]` section and at least one supported field.

NTFS ADS are not ordinary child files. If the current catalog/runner does not
enumerate or automatically stage named data streams, a disk image can contain
valid Mark-of-the-Web evidence while this manifest receives zero matches. The
coordinator must not substitute the unnamed parent file. It must:

1. enumerate the exact named `$DATA` stream `Zone.Identifier` from the NTFS
   evidence layer;
2. stage the stream bytes read-only as a regular sandbox file;
3. dispatch this technique explicitly if the manifest selector cannot see ADS
   metadata;
4. pass the ADS object as protocol `object_id` when it has its own catalog row;
5. pass `metadata.stream_name = "Zone.Identifier"`, the logical stream
   `source_path` (preferably `parent:Zone.Identifier`), and the downloaded
   file's `parent_object_id` and `parent_source_path`; and
6. preserve independently acquired timestamps in the structured metadata form
   above rather than using sandbox file times.

A copied sidecar may instead use `payload.exe.Zone.Identifier`; the relation is
derived to `payload.exe`. A generic staged filename is accepted only with the
explicit stream metadata. The worker never opens the parent file, a volume, or
an unstaged ADS.

## Protocol

Native/logical ADS representation:

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"motw-1","object_id":"ads-9","staged_path":"/sandbox/stream-9","metadata":{"source_path":"/Users/Alice/Downloads/payload.exe:Zone.Identifier","stream_name":"Zone.Identifier","parent_object_id":"file-8","parent_source_path":"/Users/Alice/Downloads/payload.exe"}}
{"type":"finish"}
```

Sidecar representation:

```json
{"type":"input","input_id":"motw-2","staged_path":"/sandbox/payload.exe.Zone.Identifier","metadata":{"source_path":"/Users/Alice/Downloads/payload.exe.Zone.Identifier"}}
```

The worker emits newline-delimited `ready`, `progress`, `artifact`, optional
`warning`/`error`, and `complete` frames.

## Bounds and fail-closed behavior

| Configuration | Default | Hard maximum |
| --- | ---: | ---: |
| `maxInputBytes` | 1 MiB | 8 MiB |
| `maxLines` | 4,096 | 65,536 |
| `maxFieldBytes` | 64 KiB | 1 MiB |

Input must be a regular staged file. Malformed encoding, missing
`[ZoneTransfer]`, or a section with no supported fields produces no artifact.
Cancellation is checked before I/O, during bounded reads, and on each line.

## Build and release validation

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./scripts/validate.sh
```

The tests cover UTF-8 and UTF-16 ADS representations, exact offsets, all five
supported fields, duplicate semantics, parent relationships, timestamp
normalization, cancellation/configuration bounds, manifest constraints,
protocol behavior, malformed URLs, and secret canaries. The release validation
runs the release binary against the synthetic sidecar, validates the emitted
artifact schema, and asserts that URL credential/query/fragment canaries are
absent from all JSONL output.

The coordinated live E01 catalog available during implementation contained no
logical `:Zone.Identifier`/`.Zone.Identifier` path and no explicitly staged ADS
row. `expected/e01-release-validation.json` therefore records an honest
zero-match/zero-artifact result. This does not assert that the underlying NTFS
volume lacks Mark-of-the-Web streams; it records the current catalog/staging
boundary and substitutes no parent file or generic text file.
