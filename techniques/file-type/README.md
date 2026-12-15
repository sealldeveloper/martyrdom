# File type identification

`org.martyrdom.file.type` is a read-only `martyrdom.plugin/v1` worker that identifies a staged regular file from its bytes rather than its name or extension. It emits one `file.type` data artifact for every input, including empty and unknown files.

This follows the behavior of Autopsy 4.23's **File Type Identification** ingest module: Autopsy identifies file types from internal signatures, applies its built-in Apache Tika rules plus user-defined offset rules, and makes the detected MIME type available to downstream modules and the `Views → File Types → By MIME Type` tree. Autopsy's documentation also notes that Extension Mismatch Detector and Keyword Search depend on these results:

- <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/file_type_identification_page.html>
- <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/ingest_page.html>

Martyrdom does not embed the JVM or claim byte-for-byte Apache Tika parity. It implements the same forensic boundary with a versioned local signature catalog, bounded text heuristics, and a compatible custom-rule seam.

## Detection and provenance

The built-in catalog is [`resources/signatures.json`](resources/signatures.json). It currently identifies common images, documents, SQLite and Windows forensic stores, archives, executables, media containers, packet captures, and mail containers. Multi-clause rules support signatures such as `RIFF` plus `WAVE`; fixed-offset rules support structures such as TAR and ISO 9660. Small structural refinements validate PE offsets and distinguish common ZIP-based formats (OOXML, APK, EPUB, and JAR) when their internal markers occur in the bounded prefix.

Each artifact contains:

- `mime_type`, `media_type`, and `media_subtype`;
- a description, confidence label, numeric confidence score, and detection method;
- logical file size (`file_size`), optional coordinator-declared size (`declared_size`), actual bytes examined, and whether the entire logical file was examined;
- the reported filename/extension and coordinator MIME value as context only (never as detection evidence);
- parser identity, signature database name/version, selected signature ID, and exact matched byte ranges.

Unknown binary data is explicitly emitted as `application/octet-stream` with `confidence: "unknown"`. An empty file is also represented as `application/octet-stream`, but with `method: "empty"`. UTF-8 text, BOM-marked Unicode text, JSON, XML, HTML, and shebang scripts have bounded content heuristics. A filename extension is never used to choose a type.

## Intentional bounded prefix materialization

A coordinator may stage only the identification prefix instead of copying an entire large file. It must explicitly declare that contract in input metadata:

```json
{
  "size": 9007199254740993,
  "materialization": {
    "kind": "prefix",
    "offset": 0,
    "length": 1048576,
    "logical_size": 9007199254740993
  }
}
```

The marker schema is [`schemas/materialization.schema.json`](schemas/materialization.schema.json). All four fields are required, and no other marker keys are accepted. `kind` must be exactly `"prefix"`; `offset` must be integer zero. `length` and `logical_size` must be JSON unsigned 64-bit integers, not strings, floating-point representations, booleans, or negative values. Preserve these integers losslessly when encoding or consuming JSON, including sizes greater than 2^53. Senders must not send duplicate JSON object keys: marker validation operates on an already-decoded metadata map, so duplicate-key rejection belongs upstream.

The worker checks, before emitting any progress, warning, or artifact:

- `length` equals the actual staged file length and is at most 4 MiB;
- `length <= logical_size`;
- `length >= min(logical_size, config.maxReadBytes)`, so an intentional prefix must fill the configured identification window (or contain the entire small/empty file);
- `metadata.size`, when present, equals `logical_size`. Legacy numeric-string declared sizes remain supported; any present `size`, `declared_size`, or `declaredSize` must parse losslessly as u64 and agree with `logical_size`.

The staged prefix may exceed the requested window, up to the 4 MiB cap; the worker still reads only `maxReadBytes`. A marker that is malformed, contradictory, underfilled, or inconsistent with the staged file produces nonrecoverable `PROTOCOL_ERROR`, without a result. Marked reads also check for size changes and unexpected EOF before emitting output; only final progress is emitted for a valid marked input. Signatures, container refinements, text heuristics, and provenance byte ranges use only bytes actually read, never assumed bytes beyond the prefix.

For valid marked inputs, `file_size` is the original `logical_size`, `declared_size` is retained when supplied, and `bytes_examined` is the actual read count. Two additional attributes record the staging provenance: `materialization_kind: "prefix"` and numeric `staged_size`. `identification_window_complete` means `bytes_examined >= logical_size`, not merely that the staged prefix was completely read. `partial_input` is **false**: the declared bounded-prefix contract was fulfilled, even when the whole logical file was not inspected. In particular, an otherwise valid JSON prefix is not treated as a complete JSON document solely because staging ended there.

Without the marker, the existing full-input artifact shape is unchanged: `file_size` remains the staged file size, no materialization attributes are added, and unexpected short staging still emits `PARTIAL_INPUT` with `partial_input: true`. A short file is never silently reinterpreted as an intentional prefix.

## Custom signatures

The coordinator may translate globally managed user rules into `start.config.customSignatures`. This mirrors Autopsy's offset plus byte/ASCII customization without granting the worker access to arbitrary configuration paths:

```json
{
  "type": "start",
  "protocol": "martyrdom.plugin/v1",
  "run_id": "run-1",
  "config": {
    "customSignatures": [
      {
        "id": "org.example.foo",
        "mimeType": "application/x-foo",
        "description": "Example Foo container",
        "confidence": 100,
        "priority": 50,
        "patterns": [
          {"offset": 0, "ascii": "FOO!"},
          {"offset": 8, "hex": "01020304"}
        ]
      }
    ]
  }
}
```

A rule has one to eight patterns. Each pattern must contain exactly one of `ascii` or `hex`. ASCII is literal and case-sensitive; hex may contain whitespace. Custom IDs, MIME syntax, descriptions, offsets, pattern lengths, confidence, count, and duplicate IDs are validated before the worker sends `ready`. Custom rules take precedence over built-in rules when all clauses match. The hard cap is 256 custom rules and 1,024 bytes per pattern.

When the built-in JSON catalog changes, update both its document version and `BUILTIN_DATABASE_VERSION` in `src/database.rs`, add a fixture or detector test, and bump the technique version when output behavior changes.

## Resource and cancellation model

- Reads at most 1 MiB per input by default; `maxReadBytes` may be set from 512 bytes to the hard 4 MiB ceiling.
- Reads in 64 KiB chunks by default and checks the shared cancellation flag before every chunk and before detection.
- Does not reject a multi-gigabyte file based on logical size; the worker reads only the bounded prefix. The coordinator may use a read-only mount or the explicit materialization contract above to avoid copying every large file. The coordinator's default staging/read window remains 1 MiB.
- Emits at most one artifact and a small number of warnings per input. The JSONL worker enforces the coordinator's current 64 MiB run-output ceiling.
- Uses no network and writes no evidence or temporary files.
- Warns with `PARTIAL_INPUT` when coordinator-declared size is larger than an **unmarked** staged file.
- Records `identification_window_complete: false` whenever bytes examined are fewer than the logical file size, including a valid intentional prefix.

Optional bounded settings are `maxReadBytes`, `readChunkBytes`, and `progressIntervalBytes`.

## Limitations

- The catalog is deliberately smaller than Apache Tika's full detector set. Unrecognized formats remain honest `application/octet-stream` results.
- ZIP subtype refinement is prefix-bounded and may remain generic when the identifying member occurs after the configured read window.
- OLE/CFB files are reported as a generic container; downstream document parsers can refine Word/Excel/PowerPoint types.
- Encrypted or heavily damaged files may expose only their outer container signature.
- MIME detection is not malware verdicting and does not execute or decompress input.

## Comparing worker performance

From the repository root, run `python3 scripts/benchmark_file_type.py /path/to/baseline /path/to/candidate` with two trusted release binaries. The benchmark alternates execution order, discards a warmup pair, validates the baseline frames, and checks each run’s entire output byte for byte on temporary synthetic files. The reported medians include process startup and protocol I/O, not fixture generation. Use `--rounds 16` for more samples. Add `--signatures` to cover all 256 initial byte values with 0, 32 and 256 custom rules, including nonzero offsets.

## Build and protocol smoke test

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release --all-targets

printf '%s\n' \
  '{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"smoke","config":{}}' \
  '{"type":"input","input_id":"pdf","staged_path":"fixtures/disguised.bin","metadata":{"source_path":"/evidence/disguised.bin"}}' \
  '{"type":"finish"}' \
  | target/release/martyrdom-file-type
```

## Integration requirements

This package intentionally changes only `techniques/file-type/**`. To bundle it, the coordinator still needs to:

1. register `techniques/file-type/technique.json` and resolve `martyrdom-file-type` from this crate's release output;
2. register and validate the `file.type` data artifact schema;
3. schedule it once for every regular file (the manifest's `/` selector is intentionally universal after coordinator path normalization), preferably early because other analyzers consume MIME type; batch very large sources across worker runs or add the protocol's Arrow path so the current 64 MiB JSONL ceiling cannot terminate a million-file source;
4. project the latest high-confidence `file.type.attributes.mime_type` into the file catalog and File Types view without overwriting acquisition provenance;
5. expose global custom signature rules as the bounded `customSignatures` start configuration.
