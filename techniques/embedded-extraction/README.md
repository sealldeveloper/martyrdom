# Embedded file extraction technique

`postmortem-embedded-extraction` is an isolated Rust `postmortem.plugin/v1` worker for bounded archive enumeration and controlled derived-file extraction.

## Autopsy parity researched

Autopsy 4.23 describes its Embedded File Extractor as opening archives and Office documents, adding extracted files beneath the parent archive, and sending those derived files back through the ingest pipeline so modules such as keyword search and hash lookup can process them. Its current implementation uses 7-Zip for ZIP, RAR, ARJ, 7z, gzip, bzip2 and tar, and a document extractor for DOC/DOCX/PPT/PPTX/XLS/XLSX/PDF embedded content. Autopsy also warns on encrypted archives. The upstream source uses an archive nesting limit of four and compression-ratio checks for zip-bomb detection.

References consulted:

- <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/embedded_file_extractor_page.html>
- <https://github.com/sleuthkit/autopsy/blob/develop/Core/src/org/sleuthkit/autopsy/modules/embeddedfileextractor/EmbeddedFileExtractorIngestModule.java>
- <https://github.com/sleuthkit/autopsy/blob/develop/Core/src/org/sleuthkit/autopsy/modules/embeddedfileextractor/SevenZipExtractor.java>
- <https://github.com/sleuthkit/autopsy/blob/develop/Core/src/org/sleuthkit/autopsy/modules/embeddedfileextractor/DocumentEmbeddedContentExtractor.java>

This implementation follows the parent/child-derived-file and recursive-ingest contract while choosing stricter, explicit resource limits and refusing ambient external executables.

## Implemented formats

| Format | Behavior |
|---|---|
| ZIP | Enumerates regular non-encrypted members; rejects links and unsafe paths; streams bounded output and SHA-256 metadata. |
| TAR | Extracts regular files only; rejects symbolic links, hard links, devices and other special entries. |
| GZIP / TGZ | Extracts the single gzip member and recursively recognizes a bounded nested TAR or other supported archive. |
| DOCX/DOCM, PPTX/PPTM, XLSX/XLSM | Treats the OOXML package as ZIP but emits only embedded `media/` and `embeddings/` payloads, not internal package XML. |
| RAR / 7z | Recognized and represented by explicit unavailable adapter plans. The worker emits `ADAPTER_UNAVAILABLE`; it never searches `PATH` or shells out. |

The RAR/7z adapter contract requires bounded member streams, explicit encryption status, normalized names, no network, no inherited environment, and cooperative cancellation. A future coordinator may inject a separately sandboxed adapter without weakening the built-in parsers.

Not yet claimed: ARJ, bzip2, legacy binary Office formats, PDF attachments, password-based decryption, multipart archives, sparse TAR reconstruction, or damaged-archive recovery.

## Protocol and controlled staging

The worker always emits one secret-safe `file.embedded` metadata artifact per accepted regular member. The artifact contains the original member path, parent container chain, format, depth, sizes, SHA-256, inferred media type, exact parser provenance, and whether the member was materialized.

Actual file creation is opt-in. The coordinator must create a fresh, trusted directory and pass it in the start config:

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{"outputDirectory":"/case/controlled/module-output/run-1"}}
{"type":"input","input_id":"archive-1","object_id":42,"staged_path":"/case/staging/input","metadata":{"source_path":"Users/alice/Downloads/evidence.zip"}}
{"type":"finish"}
```

For every materialized member the worker emits both:

```json
{"type":"artifact","input_id":"archive-1","artifact":{"type":"file.embedded","category":"data","attributes":{"member_path":"folder/file.txt","materialized":true},"provenance":{"source":"Users/alice/Downloads/evidence.zip","container":"Users/alice/Downloads/evidence.zip"},"sensitivity":"private"}}
```

and a protocol `derived_file` frame with the controlled absolute path, coordinator-relative path, original member name, `archive_member` relationship, size and SHA-256. Files are flattened to unique sequence-prefixed names inside a per-input directory; the untrusted archive hierarchy is retained only as metadata. The output root must already exist, must not be a symlink, and a pre-existing per-input directory causes a fail-closed error.

Without `outputDirectory`, the worker operates in metadata-only mode and does not write any file or emit `derived_file`. The artifact includes a coordinator action explaining how to materialize it.

**Current integration requirement:** the repository's present API coordinator explicitly rejects `derived_file` frames. Do not add this manifest to the bundled catalog until the coordinator validates the controlled output root, imports each derived file, preserves the parent relationship, and schedules the imported file for downstream techniques. Metadata-only protocol runs are compatible, but cannot provide Autopsy-style recursive ingest by themselves.

## Safety and limits

Defaults (all configurable downward/upward only within hard caps):

- 512 MiB input;
- 64 MiB per member;
- 512 MiB total extracted bytes per input;
- 10,000 archive entries across the recursive tree;
- nesting depth four (matching the current Autopsy upstream default), hard cap eight;
- 200:1 compression ratio for members at least 1 MiB, hard cap 600:1;
- 32 MiB maximum buffered nested-archive candidate;
- 256 MiB JSONL output and no network.

Additional controls:

- input must be a regular non-symlink staged file;
- absolute paths, drive prefixes, `..`, NUL/control bytes and oversized names are rejected;
- ZIP/TAR links and special device entries are never created;
- output uses `create_new`, sequence-prefixed flat names and root containment checks;
- partial output is removed on cancellation or a limit failure;
- byte limits are enforced while streaming even when an archive lies about sizes;
- encrypted ZIP entries produce warnings and are skipped;
- cancellation is checked before and during member reads;
- staged host paths are not included in artifacts; provenance uses coordinator `source_path`.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
python3 - <<'PY'
import json
from jsonschema import Draft202012Validator
schema = json.load(open('../manifest.schema.json'))
manifest = json.load(open('technique.json'))
Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```
