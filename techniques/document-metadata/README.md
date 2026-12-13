# Document metadata

`org.postmortem.document.metadata` is a bounded, offline `postmortem.plugin/v1`
file worker. It characterizes document metadata without returning document body,
macro, attachment, embedded-object, or other payload bytes.

## Supported inputs

- PDF metadata dictionary values and explicit `/URI` actions.
- ZIP-based OOXML Word, Excel, and PowerPoint packages (`docx/docm`,
  `xlsx/xlsm`, and `pptx/pptm`).
- ZIP-based OpenDocument packages (`odt`, `ods`, and `odp`).

The worker emits:

- `document.metadata`: format, normalized metadata fields, raw timestamp evidence,
  macro/active-content presence, and embedded-object presence.
- `document.external_reference`: explicit PDF URI actions and OOXML relationships
  whose `TargetMode` is `External`.

All output is marked `private`: titles, authors, organizations, local metadata,
and link targets may identify people or investigations. The technique does not
claim that an external target is safe, reachable, or malicious. It never makes
network requests.

## Timestamp honesty

Raw timestamp strings are retained. A normalized UTC value is emitted only when
the source value includes a timezone (`Z` or an explicit numeric offset). PDF
local timestamps without an offset and XML timestamps without an offset remain
raw-only. The artifact timestamp prefers normalized modified time, then created
time.

## Bounds and malformed inputs

Defaults are below immutable hard ceilings:

| Limit | Default | Hard maximum |
| --- | ---: | ---: |
| input bytes | 256 MiB | 256 MiB |
| ZIP entries | 5,000 | 10,000 |
| declared uncompressed ZIP bytes | 256 MiB | 512 MiB |
| one metadata/relationship member | 1 MiB | 2 MiB |
| metadata bytes actually parsed | 8 MiB | 16 MiB |
| compression ratio for metadata members | 100:1 | 200:1 |
| one output string | 8,192 characters | 16,384 characters |
| external references | 500 | 1,000 |
| artifacts | 501 | 1,001 |

Start configuration may lower these values with `maxInputBytes`,
`maxArchiveEntries`, `maxUncompressedBytes`, `maxMetadataMemberBytes`,
`maxParsedMetadataBytes`, `maxZipRatio`, `maxStringChars`,
`maxExternalReferences`, and `maxArtifacts`.

The ZIP central directory is checked before metadata members are read. Only
known metadata XML and OOXML relationship members are decompressed. Body XML,
macros, embedded files, media, and attachments are never read. Oversized or
suspiciously compressed metadata members fail closed. Malformed individual XML
members produce explicit partial-result warnings when other evidence can still
be retained. Cancellation is checked during archive enumeration, member parsing,
and artifact emission.

PDF parsing is deliberately conservative and bounded to the staged file. It
supports common literal, hexadecimal, UTF-16BE, and UTF-16LE metadata strings;
it is not a renderer or a complete PDF object resolver. Exact byte ranges are
reported for directly matched PDF values and URI actions. OOXML/ODF provenance
reports exact package member names.

## Development

```bash
cargo test --all-targets
```

Fixtures are synthetic and contain no private evidence. JSON schemas under
`schemas/` describe the emitted attribute objects.
