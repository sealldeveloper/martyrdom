# Zoom decrypted database parser

`org.martyrdom.chat.zoom-decrypted` is a standalone, offline `martyrdom.plugin/v1` forensic technique package for parsing decrypted plaintext Zoom SQLite databases (`zoomus.db`, `zoommeeting.db`, `decrypted_copy` exports produced by `org.martyrdom.chat.zoom-native-db`, or plaintext Zoom SQLite exports).

## Supported tables and outputs

The parser inspects `sqlite_master` and `pragma_table_info` dynamically across Zoom client versions and emits normalized artifacts with `app: "Zoom"`, `table_name`, `sqlite_rowid`, and full SHA-256 provenance:

- **Configuration (`zoom_kv`, `zoom_conf_kv`) -> `app.setting`**: Extracts non-secret account/client/session metadata (`user_id`, `user_email`, `user_name`, `account_id`, `zoom_version`, `last_login`, etc.). Sensitive keys (`token`, `cookie`, `password`, `secret`, `win_osencrypt_key`, `jwt`, `oauth`, etc.) and credential-shaped values are redacted (`value: null`, `redacted: true`) without emitting secret material.
- **Contacts (`zoom_mm_buddy`, `zoom_buddy`, `contacts`, `zoom_contacts`) -> `chat.contact`**: Extracts `jid`, `email`, `display_name`/`screen_name`, `phone`, `department`, `company`, and `is_external`.
- **Channels / Sessions (`zoom_mm_session`, `zoom_mm_channel`, `zoom_sessions`, `channels`) -> `chat.conversation`**: Extracts `session_id`/`channel_id`, `name`, `topic`, `session_type`, `member_count`, and `last_message_time` (RFC 3339 UTC).
- **Messages (`zoom_mm_message*`, `zoom_chat_message*`, `messages`) -> `chat.message`**: Extracts `message_id`, `session_id`, `sender_jid`, `sender_name`, `body`, `timestamp` (Unix s/ms/us/ns or ISO-8601 normalized to RFC 3339 UTC), `message_type`, `is_edited`, `is_deleted`, and `reply_to`. Field-level encrypted payloads (binary blobs, `ZWOSKEY`/`ZME2E`/`ENC:` prefixes, encrypted JSON envelopes, high-entropy opaque ciphertext, or explicit encryption column flags) are flagged cleanly with `field_encrypted: true` and `body: null`.
- **Meetings / Calls (`zoom_meeting_history`, `meeting_history`, `zoom_call_history`, `meetings`) -> `chat.call`**: Extracts `meeting_number`, `meeting_id`, `topic`, `host_name`, `host_id`, `start_time`, `end_time`, `duration_seconds` (computed from `end_time - start_time` when omitted), `join_url`, and `participants`.

## Safety and protocol contract

- Verifies the exact `SQLite format 3\0` header; still-encrypted SQLCipher inputs are skipped cleanly with `0` artifacts and a non-fatal `ENCRYPTED_INPUT` warning frame.
- Copies the database (and optional `-wal` companion) into a private temporary directory, rejecting symlinks and oversized inputs, and locks down the SQLite handle with `PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;`. Source files are never modified.
- Enforces bounded row caps (`maxRowsPerTable`, default and maximum `50_000`) and cooperative cancellation (`cancel` frame).
- Strictly offline (`network: false`), limits `512 MiB` RAM, `600s` timeout, `64 MiB` output.

## Verification

```bash
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/zoom-decrypted-parser/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/zoom-decrypted-parser/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate zoom-decrypted-parser
```
