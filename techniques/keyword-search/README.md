# Keyword Search technique

`postmortem-keyword-search` is a read-only `postmortem.plugin/v1` worker for bounded in-line keyword searching during ingest. It implements the defensible core of Autopsy 4.23 Keyword Search without coupling the technique to Postmortem's API, analytical stores, or rebuildable full-text index.

## Behavior

The worker accepts named keyword lists. Each expression has one of three match types:

- **exact** — case-insensitive by default and accepted only when both sides are non-word boundaries. Spaces and punctuation are allowed;
- **substring** — case-insensitive by default and may match inside a word. To avoid ambiguous Autopsy-incompatible configuration, it accepts only letters, numbers, and underscore;
- **regex** — Rust's linear-time `regex` engine with bounded pattern and compiled-program sizes. Backreferences and look-around are intentionally unavailable. Expressions that can match an empty string are rejected.

A list name and stable list ID are copied to every `analysis.keyword_hit`. Lists can request an inbox-style notification using `notify: true`; the worker records `notify_requested=true`, but the coordinator/UI owns actual notification delivery.

Search fields are explicit. Expressions search `content` by default and may instead or additionally search `filename` and `path`. This preserves Autopsy's ability to locate names using regular expressions without silently searching metadata for every content term.

The technique borrows Postmortem search-boundary concepts without depending on or modifying `crates/postmortem-search`: bounded document text, safe regex planning, plain-text snippets, character highlight ranges, cancellation, and deterministic query-plan fingerprints.

## Text extraction

The worker reads only coordinator-staged regular files and never writes evidence.

1. UTF-8, UTF-16LE, and UTF-16BE text are decoded when a BOM, a known text extension, or a high printable-text ratio supports that interpretation.
2. ZIP/XML document families (`docx`, `xlsx`, `pptx`, OpenDocument, and EPUB) are read with member-count, member-size, aggregate-text, and compression-ratio limits. Only recognized text members are considered; member names are normalized and traversal components are discarded.
3. Unsupported/binary formats fall back to bounded printable ASCII/UTF-8-compatible and UTF-16LE/BE string extraction. The default mirrors Autopsy's practical English UTF-8/UTF-16 fallback.

Every hit states its coordinate space:

- `source_bytes` means the provenance offset and length identify exact bytes in the staged source representation;
- `decoded_text` means offsets are in decoded text and the provenance covers the source string region;
- `extracted_member_text` means offsets are in text extracted from the named ZIP member.

Snippets are plain text and include `snippet_highlight_start` / `snippet_highlight_end` character offsets. Consumers must render snippets as text, never HTML.

## Configuration

```json
{
  "keywordLists": [
    {
      "id": "case-identifiers",
      "name": "Case identifiers",
      "notify": true,
      "keywords": [
        { "value": "Project Falcon", "matchType": "exact" },
        { "value": "falcon", "matchType": "substring" },
        { "value": "CASE-[0-9]{4,8}", "matchType": "regex" },
        { "value": ".*\\.kdbx", "matchType": "regex", "fields": ["filename", "path"] }
      ]
    }
  ],
  "builtInLists": ["email_addresses", "ipv4_addresses", "urls", "phone_numbers"],
  "skipKnownFiles": true,
  "maxInputBytes": 134217728,
  "maxExtractedTextBytes": 8388608,
  "maxArchiveMemberBytes": 8388608,
  "maxArchiveMembers": 1024,
  "maxHitsPerInput": 10000,
  "snippetChars": 240,
  "minStringChars": 4,
  "extractUtf8Strings": true,
  "extractUtf16Strings": true,
  "extractOoxml": true
}
```

Built-in lists are opt-in because broad phone, URL, IP, and email expressions can create many false positives, matching Autopsy's warning. `skipKnownFiles` checks coordinator metadata (`known_status` / `knownStatus`) and skips known-good/uninteresting inputs before opening the staged file.

Hard limits reject more than 128 lists, 2,048 expressions, 512 KiB of expression text, a regex over 512 bytes, an input over 512 MiB, or 100,000 hits per input. Defaults are substantially lower. Output is capped at 256 MiB by the protocol worker.

## Protocol example

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"kw-1","config":{"keywordLists":[{"name":"Triage","keywords":[{"value":"password","matchType":"exact"}]}]}}
{"type":"input","input_id":"file-1","staged_path":"/controlled/stage/42","metadata":{"source_path":"Users/alice/notes.txt","basename":"notes.txt","known_status":"unknown"}}
{"type":"finish"}
```

The worker emits `ready`, `artifact`, `warning`, `progress`, `error`, and per-input `complete` frames. Staging paths are never emitted. A SHA-256 fingerprint of the complete search plan is included in `ready` and each hit for reproducibility.

## Honest differences and gaps

- This package implements **in-line ingest search only**. It does not build the case-wide Tantivy index and does not enable post-ingest ad-hoc searching. API integration should separately feed authoritative extracted-text documents into `postmortem-search` if full-text retention is enabled.
- Regex semantics are Rust regex semantics, not Java or Lucene regex semantics. The selected engine is recorded by the parser identity and documented rather than claiming exact Autopsy/Solr parity.
- There is no OCR, Tesseract language-pack integration, PDF layout parser, legacy binary Office parser, PST/OST parser, or decryption. PDFs and unsupported documents receive bounded binary-string fallback only.
- Unknown XML entities are not expanded, external entities are never fetched, and encrypted archives are not searched.
- Text extraction is deliberately capped. `text_truncated` and warnings disclose incomplete coverage.
- Hits may contain private evidence text. The artifact sensitivity is `private`, and only a bounded match plus snippet is emitted; full extracted documents are not placed on stdout.

## Integration requirements

To bundle the technique, the coordinator must add `org.postmortem.keyword.search` to its technique catalog, resolve `postmortem-keyword-search`, and provide investigator-authored configuration at run start. It should remain opt-in until the UI can configure lists and show that full-text indexing is separate. The manifest intentionally selects all staged files up to its hard byte ceiling because keyword ingest is content-wide analysis.

## Build and verification

```bash
cargo fmt --check --manifest-path techniques/keyword-search/Cargo.toml
cargo clippy --all-targets --all-features --manifest-path techniques/keyword-search/Cargo.toml -- -D warnings
cargo test --all-targets --manifest-path techniques/keyword-search/Cargo.toml
cargo doc --no-deps --manifest-path techniques/keyword-search/Cargo.toml
cargo build --release --manifest-path techniques/keyword-search/Cargo.toml
```
