# WhatsApp Encrypted Backup Recovery (crypt14/crypt15)

`org.martyrdom.chat.whatsapp-crypt-recovery` is a standalone, **default-off** offline `martyrdom.plugin/v1` file worker for authenticated recovery of Android WhatsApp encrypted SQLite backups (`msgstore.db.crypt14`, `msgstore.db.crypt15`, `wa.db.crypt14`, `wa.db.crypt15`, and other `*.crypt14`/`*.crypt15` backups).

Verified plaintext SQLite copies are exported as restricted `decrypted_copy` derived files (for example, `msgstore.db` or `wa.db`) so Martyrdom's `org.martyrdom.chat.whatsapp` worker can parse messages, contacts, calls, and media.

No live device, cloud service, or network resource is accessed. Evidence files are never modified.

## Modes & Key Sources

### Default-off inventory mode (`whatsappDecrypt: false`)

- Rejects any examiner-supplied key material (`INVALID_CONFIG`).
- Reads at most 4 KiB of the backup prefix header to parse non-secret protobuf metadata (`crypt_version`, `key_type`, `app_version`, `jid_suffix`, `backup_version`, `has_iv`).
- Emits a state-only restricted `file.decrypted` artifact with `decryption_state: "decryption_disabled"`, `materialized: false`, and no `derived_file`.

### Authenticated decryption mode (`whatsappDecrypt: true`)

Requires an absolute, existing, non-symlink `outputDirectory` and exactly one mutually exclusive key source:

1. **`whatsappE2eeKeyHex`** (64 hex chars / 32-byte E2EE root key, for `crypt15`):
   - Derives the 32-byte AES-256-GCM key via HKDF-SHA256:
     - `prk = HMAC-SHA256(key = [0u8; 32], msg = root_key)`
     - `aes_key = HMAC-SHA256(key = prk, msg = b"backup encryption\x01")`
2. **`whatsappKeyHex`** (64 hex chars / 32-byte raw AES-256 key):
   - Direct AES-256-GCM key for `crypt14` or pre-derived `crypt15`.
3. **Staged Android keyfile companion** (regular non-symlink file <= 1 KiB in the input's staging directory):
   - `key` (exact 158 bytes, for `crypt14`): final 32 bytes (`[126..158]`) used directly as the AES-256-GCM key.
   - `encrypted_backup.key` (exact 158 bytes or raw 32 bytes, for `crypt15`): final 32 bytes extracted as E2EE root key and derived via HKDF-SHA256 (`"backup encryption"`).

## Verification & Security Boundaries

- Bounded pure-Rust protobuf wire reader validates `header_size`, optional `0x01` feature-flag byte, `C14Cipher`/`C15IV` IV extraction (first 12 bytes = AES-256-GCM nonce), and `BackupMetadata`.
- AES-256-GCM authentication is required on the ciphertext immediately following the header (with documented trailing checksum footer handling for `crypt14`).
- Authenticated plaintext is decompressed via streaming `ZlibDecoder` with a strict output cap of `min(512 MiB, 100 * ciphertext_len)` to prevent zip bombs.
- Decompressed output must begin with `SQLite format 3\0`, pass read-only `PRAGMA quick_check = "ok"` (`query_only=ON`, `trusted_schema=OFF`, `cell_size_check=ON`), and contain at least one non-internal, non-virtual user table in `sqlite_master`.
- Exported files are written atomically with `create_new` (`0600`) inside a per-input `0700` directory under `outputDirectory`. Any failure removes partial files and directories before emitting a state-only restricted failure artifact.
- Key material and buffers are zeroized on drop and never reflected in stdout, stderr, or artifacts.

## Build & Verification

```bash
python3 scripts/techniques.py validate whatsapp-crypt-recovery
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/whatsapp-crypt-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/whatsapp-crypt-recovery/Cargo.toml --offline --all-targets
```
