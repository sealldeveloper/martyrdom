# Postmortem email parser

Read-only `postmortem.plugin/v1` worker for forensic email normalization.

An explicitly separate, opt-in **`org.postmortem.email.headers`** dispatch package reuses this library for bounded header-only observations of EML sources up to 256 MiB. It emits only `email.message_headers`, never silently replaces this worker's full-message/attachment analysis, and leaves the full parser's 128-MiB selectors and limits unchanged. See [the dedicated header-only contract](docs/header-only.md).

## Autopsy parity and honest coverage

Autopsy 4.23 documents its Email Parser as signature-detecting **MBOX, EML, and PST**, creating one result per message and derived files for attachments. Its API documentation describes the PST processing path as handling **PST/OST**. MSG is not documented as built-in Email Parser coverage.

This isolated implementation provides native, bounded parsing for:

- RFC 5322 / MIME `.eml` messages;
- mbox/mboxrd containers, including `>From ` unquoting;
- nested `message/rfc822` parts within configured depth limits.

PST, OST, and Outlook MSG are signature-recognized but are **not decoded in-process**. The library exposes the `CompoundMailAdapter` seam through `parse_input_with_adapter`; the production worker uses `NoCompoundMailAdapter` and emits an `ADAPTER_REQUIRED` warning rather than pretending that a proprietary container was parsed. A future isolated adapter can use libpff or another reviewed decoder without changing native EML/MBOX normalization.

Sources consulted:

- Autopsy 4.23 Email Parser user guide: <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/email_parser_page.html>
- Autopsy 4.23 Email Parser API documentation: <https://www.sleuthkit.org/autopsy/docs/api-docs/4.23.0/classorg_1_1sleuthkit_1_1autopsy_1_1thunderbirdparser_1_1_thunderbird_mbox_file_ingest_module.html>

## Output

The worker emits:

- `email.message` — normalized sender/recipient groups, IDs/thread references, raw and RFC 3339 dates, selected safe headers, bounded text/HTML bodies and hashes;
- `email.attachment` — name, MIME type, decoded size and SHA-256 only (never attachment bytes);
- `email.relationship` — stable message-to-attachment and message-to-nested-message edges.

Every artifact contains its source container, container format, message index, source byte range where available, content digest, parser identity, and sensitivity label. Bodies and addresses are email evidence and are marked `sensitive`. Raw DKIM/ARC/authentication headers, transfer payloads, and attachment bytes are never emitted. Body output can be disabled with `includeBodies: false`; hashes, lengths, and truncation flags remain.

## Resource controls

Defaults can only be reduced or raised up to hard caps:

| Configuration | Default | Hard cap |
| --- | ---: | ---: |
| `maxInputBytes` | 128 MiB | 128 MiB |
| `maxMessageBytes` | 32 MiB | 64 MiB |
| `maxMessages` | 10,000 | 100,000 |
| `maxMimeParts` | 1,000 | 5,000 |
| `maxDecodedBytesPerMessage` | 64 MiB | 128 MiB |
| `maxDecodedBytesTotal` | 256 MiB | 512 MiB |
| `maxBodyChars` | 128 KiB per representation | 1 MiB |
| `maxNestedDepth` | 4 | 16 |
| `maxArtifacts` | 100,000 | 500,000 |

Cancellation is checked between container reads, messages, MIME parts, nested messages, and emissions. Oversized individual MBOX messages are skipped with warnings; an oversized EML input is rejected. The parser never writes extracted attachments to disk.

## Protocol example

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{"includeBodies":true,"maxBodyChars":65536}}
{"type":"input","input_id":"mail-1","staged_path":"/staging/Inbox.mbox","companions":[],"metadata":{"source_path":"Users/alice/Library/Thunderbird/Profiles/demo/Mail/Inbox"}}
{"type":"finish"}
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```
