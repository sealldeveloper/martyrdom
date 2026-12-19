# Desktop mail clients technique

`org.martyrdom.mail.clients` is a read-only, bounded `martyrdom.plugin/v1` worker for mail downloaded by Mozilla Thunderbird, Apple Mail, and Microsoft Outlook. It maps messages and attachments to stable client, profile, account, identity, and folder entities instead of presenting every mailbox as an unrelated loose email file.

## Supported evidence

### Mozilla Thunderbird

- `prefs.js`: extracts the account/server/identity graph (`mail.account.*`, `mail.server.*`, and `mail.identity.*`) and emits all parsed mail preference values verbatim (bounded by `maxTextChars`), including password, OAuth, token, credential, secret, and authentication keys.
- `global-messages-db.sqlite`: reads Gloda message, identity, and folder metadata with SQLite row provenance. WAL/SHM companions are copied into a private temporary directory when the coordinator stages them.
- MBOX/MBX: parses bounded mboxrd messages and MIME attachments. Common extensionless Thunderbird mailboxes are accepted when the coordinator identifies them as `application/mbox` or an examiner selects/renames them with an MBOX extension. The manifest intentionally does **not** select every extensionless file below `Mail/` or `ImapMail/`, because doing so would stage arbitrary attachments and unrelated files.
- `.msf`: maps the client/profile/account/folder and emits an explicit metadata-only warning. It does not pretend that the Mork index is the authoritative message body store.

### Apple Mail

- `Accounts.plist`: extracts an allowlisted account name/identifier, email addresses, and server hostname. Passwords, tokens, authentication dictionaries, and arbitrary plist data are excluded.
- `Envelope Index`: reads known message/address/recipient/subject/mailbox columns using schema discovery and exact SQLite row provenance.
- `.emlx`: validates the decimal RFC 5322 byte length, parses only that byte range as the message, and treats the trailing plist as bounded client-state metadata. Standard Apple Mail bits for read, deleted, flagged, and draft are retained along with the exact raw flag integer.

### Microsoft Outlook

PST/OST and MSG signatures are recognized. The crate exposes the bounded `OutlookAdapter` trait, but the production executable installs `NoOutlookAdapter` and emits `OUTLOOK_ADAPTER_REQUIRED`. This is deliberate: the worker does not claim that a filename or a partial proprietary-container implementation extracted mail. A reviewed adapter must stream the same normalized artifacts and obey the supplied limits and cancellation token.

## Exact outputs

- `email.client`
- `email.profile`
- `email.account`
- `email.identity`
- `email.folder`
- `email.message`
- `email.attachment`
- `email.relationship`

All artifacts include `client_id`, `client_name`, `profile_id`, profile path/name, a versioned schema marker, and exact source provenance. Relationships connect client → profile → account → identity/folder → message → attachment, and every message has a `message_observed_in_file` link to a stable evidence-file entity plus the exact source object ID. Email addresses are normalized only by trimming and ASCII lowercase; the original address is retained.

Message artifacts include Message-ID, stable `dedupe_key`, sender/recipient sets, subject, raw and normalized date when available, folder/account/thread IDs, evidenced state, source size, and occurrence locators. Gloda and Envelope Index records are marked `index_metadata_only`. Attachment artifacts contain only name, MIME type, decoded size, content ID, and SHA-256; attachment bytes are never emitted.

## Deduplication and provenance

Within one MBOX or SQLite input, duplicate Message-IDs are emitted once and all byte offsets or row locators are retained in `evidence_occurrences`; RFC 5322 occurrences also retain their individual SHA-256 so divergent content reusing one Message-ID remains visible. Missing Message-IDs fall back to content SHA-256 for RFC 5322 evidence or an exact source-row identity for metadata-only indexes. Across separate scheduled inputs, every message uses the same stable `email-message` entity ID and `dedupe_key`; the coordinator/API must upsert or group on that key while retaining each artifact's provenance. A file-mode worker cannot retract an artifact already accepted for a previous input, so cross-input coalescing is explicitly an integration responsibility rather than a false in-worker claim.

## Privacy and security

- Network access is disabled.
- Message bodies default to **off**. `includeBodies=true` enables bounded text/HTML fields; they remain marked `sensitive`. Body SHA-256 and character counts remain available when bodies are off.
- DKIM, Authentication-Results, authorization, credential, token, and arbitrary headers are not emitted.
- Attachment bytes are never emitted. Parsed Thunderbird `mail.*` preferences are emitted verbatim (bounded by `maxTextChars`).
- SQLite is copied and opened read-only with `query_only`, `trusted_schema=OFF`, a cancellation progress hook, row bounds, and text/blob omission.
- Inputs must be allocated regular files when the coordinator supplies those metadata flags. Symlinks are rejected before reads/copies.
- Decimal string fields are used for file sizes, row/message counts, offsets, and client-native integer state. Timestamp evidence retains raw value, epoch, unit, and normalized UTC only when conversion succeeds.

## Bounds and configuration

Defaults: 512 MiB input, 64 MiB per RFC 5322 message, 100,000 messages, 500,000 SQLite rows, 500,000 artifacts, 2,000 MIME parts, 128 KiB text/body fields, and progress every 500 records. Hard limits are enforced in `src/model.rs`. The manifest gives the worker 768 MiB memory, 30 minutes, and 256 MiB protocol output.

Configuration keys: `maxInputBytes`, `maxMessageBytes`, `maxMessages`, `maxArtifacts`, `maxSqliteRows`, `maxTextChars`, `maxBodyChars`, `maxMimeParts`, `progressInterval`, and `includeBodies`.

## Coordinator and UI integration

The coordinator should:

1. stage SQLite `-wal`/`-shm` companions beside the selected Gloda/Envelope database;
2. identify extensionless Thunderbird MBOX evidence without scheduling every file in a profile;
3. coalesce current-run `email.message` artifacts by `dedupe_key`/`entity_id` while preserving occurrence provenance;
4. register a reviewed Outlook adapter separately if proprietary-container support is required;
5. keep this technique opt-in by default because mail bodies and addresses are sensitive and mailbox files can be large.

The UI should group messages under client → profile → account → folder, expose identities/accounts as first-class nodes, show the `index_metadata_only` distinction, require confirmation before revealing/copying bodies, and render all evidence occurrences. It must not label Outlook containers as parsed when `adapter_required` is present.

## Validation

```bash
cargo test --locked --manifest-path techniques/mail-clients/Cargo.toml --all-targets
RUSTFLAGS='-D warnings' cargo check --locked --manifest-path techniques/mail-clients/Cargo.toml --all-targets
cargo build --locked --manifest-path techniques/mail-clients/Cargo.toml --release --all-targets
techniques/mail-clients/release-validate.sh
```

Synthetic fixtures cover Thunderbird preferences, duplicated MBOX messages and MIME attachments, Gloda rows, Apple accounts, EMLX state, Envelope Index joins, Outlook fail-closed behavior, schema/manifest validation, and JSONL framing. Optional read-only corpus validation is enabled with `MARTYRDOM_MAIL_CLIENT_CORPUS=/path`; it scans at most 256 files to depth 20, disables bodies, and reports matches and parse outcomes honestly. No PST/OST/MSG corpus is claimed as parsed by the production worker.
