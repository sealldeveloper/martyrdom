# Apple Notes (NoteStore.sqlite) parser and locked-note recovery

`org.martyrdom.apple.notes-recovery` is an opt-in, bounded offline forensic technique for parsing Apple Notes `NoteStore.sqlite` databases (macOS and iOS) and decrypting password-protected notes (`ZISPASSWORDPROTECTED = 1`).

## Capabilities

- **Safe SQLite Staging**:
  - Rejects symlinks and non-regular files for both `NoteStore.sqlite` and same-directory `-wal`/`-shm` companions.
  - Copies inputs into a private temporary directory with strict size bounds before opening read-only (`PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`).
  - Inspects `ZICCLOUDSYNCINGOBJECT` and `ZICNOTEDATA` columns dynamically across macOS and iOS schema versions.
- **Metadata & Hierarchy Correlation**:
  - Converts Apple Core Data timestamps (epoch `2001-01-01T00:00:00Z` / Unix `978307200`) across `ZCREATIONDATE`..`ZCREATIONDATE3` and `ZMODIFICATIONDATE`..`ZMODIFICATIONDATE1` to RFC 3339 UTC.
  - Correlates folders (`ZFOLDER` -> `ZTITLE2`, including nested `ZPARENT` folder paths), accounts (`ZACCOUNT*`), deletion status (`ZMARKEDFORDELETION`), pinned/persistent flags, snippets, titles, and UUID identifiers.
- **Bounded Gzip + Protobuf `ZDATA` Decoding**:
  - Decompresses `ZDATA` with a 16 MiB cap and a 100:1 zip-bomb guard.
  - Decodes Apple Notes `NoteStoreProto` wire frames in pure Rust to extract full UTF-8 `body_text`, checklist items (`done`/`todo`), link URLs, and attachment metadata (`attachment_identifier`, `type_uti`).
- **Authenticated Password-Locked Note Decryption**:
  - Derives the 16-byte KEK via PBKDF2-HMAC-SHA256 (`ZCRYPTOSALT`, `ZCRYPTOITERATIONCOUNT` bounded to `1..=5_000_000`).
  - Unwraps `ZCRYPTOWRAPPEDKEY` (24 bytes) with RFC 3394 AES-128 Key Unwrap, authenticating the 64-bit `0xA6A6A6A6A6A6A6A6` integrity register in constant time.
  - Decrypts `ZDATA` (or `ZMERGEABLEDATA` fallback) with AES-128-GCM supporting both 16-byte Apple IVs (`AesGcm<Aes128, U16>`) and 12-byte IVs (`Aes128Gcm`) with 16-byte `ZCRYPTOTAG`.
  - Emits `decryption_state: "secret_required"` (with non-secret `password_hint`) when no password is supplied, `decryption_state: "decryption_failed"` on wrong password or failed authentication, and `sensitivity: "secret"` with `attributes.secret_fields: ["body_text"]` and `decryption_authenticated: true` when unlocked.

## Ephemeral Configuration

Accepted `start.config` fields (unknown fields are rejected with `INVALID_CONFIG`):

- `appleNotesPassword` (optional string, 1..1024 bytes, no NUL; zeroized in memory and never reflected in stdout, stderr, progress, or error frames)
- `maxInputBytes` (optional integer, 1..536870912, default `536870912`)
- `maxNotes` (optional integer, 1..100000, default `50000`)

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/apple-notes-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/apple-notes-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate apple-notes-recovery
```
