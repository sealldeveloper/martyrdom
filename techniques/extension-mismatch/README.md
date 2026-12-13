# Extension mismatch detector

`org.postmortem.extension.mismatch` is a read-only `postmortem.plugin/v1` file technique that compares a filename extension with a MIME type determined from file content. It emits an `analysis.extension_mismatch` result only when a supported MIME-to-extension rule is violated.

The design follows Autopsy 4.23's **Extension Mismatch Detector**:

- it consumes File Type Identification results rather than guessing type from the filename;
- it ignores known-good/NSRL files by default;
- it uses a configurable MIME-to-allowed-extension map;
- it can analyze all supported types, exclude text, or restrict analysis to media and executables;
- it reports findings as likely-notable analysis results.

References:

- <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/extension_mismatch_detector_page.html>
- <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/file_type_identification_page.html>
- <https://raw.githubusercontent.com/sleuthkit/autopsy/develop/Core/src/org/sleuthkit/autopsy/modules/fileextmismatch/mismatch_config.xml>

## Input contract

The preferred input is the output of `org.postmortem.file.type`, supplied by the coordinator in one of these forms:

```json
{
  "file_type": {
    "mime_type": "application/pdf",
    "confidence_score": 100,
    "signature_id": "document.pdf",
    "byte_ranges": [{"offset": 0, "length": 5}],
    "bytes_examined": 65536
  }
}
```

or:

```json
{
  "artifacts": [{
    "type": "file.type",
    "attributes": {
      "mime_type": "application/pdf",
      "confidence_score": 100,
      "signature_id": "document.pdf"
    }
  }]
}
```

The worker also accepts `detected_mime_type`, `detected_mime_types`, and their camel-case equivalents. A generic `mime_type` is treated as lower-confidence coordinator metadata and is locally checked when local detection is enabled; if no strong local signature confirms any type, that generic value is ignored rather than used for a verdict. MIME parameters are removed and common aliases are canonicalized.

Filename context is taken from `basename`, `file_name`, `fileName`, or `name`, then from the canonical `source_path`. `known_status`, `known`, `deleted`, `unallocated`, and `allocated` control the safe default skips. The coordinator should supply allocation and known-file state from the evidence catalog rather than the staged temporary file.

If no trusted detected MIME is present, the worker reads at most a bounded prefix and recognizes strong signatures for common documents, archives, executables, images, media, SQLite, packet/mail containers, and selected forensic stores. Filename extension is never used as MIME evidence.

## Mapping database

[`resources/mime_extensions.json`](resources/mime_extensions.json) is the curated, versioned `postmortem-extension-map` database. It begins with Autopsy's permissive defaults and adds modern formats and aliases. Only MIME types in this allowlist are analyzed; an unknown MIME is skipped instead of being called a mismatch.

Rules intentionally avoid common false positives:

- generic ZIP accepts ZIP-based Office, Java, Android, browser-extension, OpenDocument, EPUB, KMZ and related container extensions;
- generic OLE accepts the common legacy Office, installer, message and Windows structured-storage extensions;
- JPEG/PNG/GIF mappings tolerate the cross-image extensions allowed by Autopsy's default map;
- multi-suffix filenames are checked against both the last suffix and bounded compound suffixes, so `cache.db.keep` can match `db.keep`;
- dotfiles such as `.bashrc` are extensionless, not files with extension `bashrc`;
- unsupported and `application/octet-stream` detections are not flagged.

Per-run custom rules are bounded to 256 MIME mappings and 256 extensions per mapping. They may merge with or replace a built-in rule:

```json
{
  "customMappings": [{
    "mimeType": "application/x-example",
    "family": "container",
    "extensions": ["example", "ex2"],
    "replace": true
  }]
}
```

Extensions are lowercase-normalized, leading dots are removed, and path/control characters are rejected.

## False-positive controls

Defaults are deliberately conservative:

- `skipKnownFiles: true` — skip known-good/NSRL files;
- `skipExtensionless: true` — do not flag files without an extension;
- `skipDeletedFiles: true` — deleted/unallocated content is often cross-linked or stale;
- `analyzeAmbiguous: false` — suppress files with multiple conflicting content types;
- `localDetection: true` — inspect a bounded prefix when type evidence is absent or generic;
- `verifyMetadataDetection: false` — trust explicit `file.type`/detected-MIME evidence unless opted into local cross-checking;
- `minimumConfidenceScore: 70`;
- `checkType: "all"` — alternatives are `"no_text"` and `"media_and_executable"`.

Local detection treats `CA FE BA BE` as ambiguous Java/fat-Mach evidence and detects appended ZIP signatures as possible embedded/polyglot content. Those cases produce no verdict by default. Setting `analyzeAmbiguous: true` is an explicit analyst choice; the resulting confidence is capped at 50.

Bounded I/O settings are `maxReadBytes` (default 1 MiB, hard maximum 4 MiB) and `readChunkBytes` (default 64 KiB, maximum 256 KiB). Cancellation is checked before every read chunk and before analysis.

## Output

A mismatch emits one `analysis.extension_mismatch` artifact with:

- canonical source path/object identity and filename;
- observed and compound extension candidates;
- selected MIME type and all competing MIME evidence;
- allowed extensions, mapping family/origin/version;
- `unexpected_extension` or `missing_extension` reason;
- `likely_notable` score and confidence;
- exact MIME-evidence provenance, signature ID, inspected byte count and byte ranges where available.

The formal artifact contract is [`schemas/analysis.extension_mismatch.v1.json`](schemas/analysis.extension_mismatch.v1.json). No file contents, extracted strings, credentials, or arbitrary metadata are copied into output.

Matches and safe skips are represented only in completion statistics, not as artifacts.

## Resource model and limitations

- Evidence is opened read-only. The worker does not write temporary files or use the network.
- Total file size is not a rejection condition because local inspection is prefix-bounded.
- The JSONL worker enforces a 64 MiB run-output ceiling, though it emits at most one artifact per input.
- Local signature coverage is intentionally smaller than `org.postmortem.file.type`; scheduling after that technique gives broader and more precise results.
- A generic container signature cannot always identify its inner document subtype within the read window. The permissive container rules intentionally prefer a missed mismatch over a false accusation.
- Encrypted, truncated, damaged, sparse, or cross-linked files may not yield reliable local detection.
- This analysis identifies naming disguise indicators; it is not a malware verdict.

## Build and protocol smoke test

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release --all-targets

printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{}}' \
  '{"type":"input","input_id":"invoice","staged_path":"fixtures/disguised.exe","metadata":{"source_path":"/evidence/invoice.exe","detected_mime_type":"application/pdf"}}' \
  '{"type":"finish"}' \
  | target/release/postmortem-extension-mismatch
```

## Integration requirements

This package intentionally changes only `techniques/extension-mismatch/**`. To bundle it, the coordinator still needs to:

1. register and validate `technique.json`, resolve the `postmortem-extension-mismatch` executable, and register the `analysis.extension_mismatch` schema;
2. schedule it after `org.postmortem.file.type` and Hash Lookup so detected MIME and known-good state can be supplied in input metadata;
3. run it only for allocated regular files, even though the worker defensively rejects non-files and skips deletion metadata;
4. expose the bounded per-run settings and globally managed custom mappings without allowing arbitrary filesystem paths;
5. show results under an Analysis Results / Extension Mismatch node with the `likely_notable` score, while retaining the source file relationship.
