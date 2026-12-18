# FileZilla Client credentials and transfer queue recovery

`org.martyrdom.remote.filezilla-recovery` is a standalone, opt-in offline forensic technique for recovering FileZilla Client saved/recent server configurations, credentials, and transfer queue history (KAPE `Targets/Apps/FileZillaClient.tkape`).

## Supported inputs

- `sitemanager.xml`: saved sites and nested `<Folder>` hierarchy (`source_kind: "site_manager"`), up to 16 MiB.
- `recentservers.xml`: Quickconnect recent servers (`source_kind: "recent_server"`), up to 16 MiB.
- `filezilla.xml`: `<LastServer>` entry (`source_kind: "last_server"`) and `<Setting name="Master password encryptor">` metadata, up to 16 MiB.
- `queue.sqlite3`: transfer queue database (`servers`, `files`, `local_paths`, `remote_paths`) with optional `-wal` companion copied to a private temporary directory, up to 128 MiB and bounded to 50,000 rows.

## Password recovery and security boundaries

- **Plaintext (`encoding="plain"` or absent)**: emitted with `decryption_method: "plaintext"`, `decryption_authenticated: false`, `sensitivity: "secret"`, and `secret_fields: ["password"]`.
- **Base64 (`encoding="base64"`)**: decoded as UTF-8 and emitted with `decryption_method: "filezilla_base64"`, `decryption_authenticated: false`, `sensitivity: "secret"`, and `secret_fields: ["password"]`.
- **Master-password encrypted (`encoding="crypt"`)**:
  - Uses pure-Rust RFC 7748 Curve25519 (X25519) scalar multiplication, `PBKDF2-HMAC-SHA256(master_password, salt, 100_000)` with RFC 7748 scalar clamping, SHA-256 key/nonce derivation, and AES-256-GCM authenticated decryption.
  - Accepts optional ephemeral start configuration key `filezillaMasterPassword` (`1..=1024` bytes, no NUL characters, stored in `Zeroizing<String>`).
  - When `filezillaMasterPassword` is omitted, full server metadata and `pubkey` are emitted with `decryption_state: "secret_required"` and `sensitivity: "private"` (no password).
  - Wrong passwords or tampered ciphertexts fail closed with `decryption_state: "decryption_failed"` and `sensitivity: "private"`.
- **Transfer queue (`queue.sqlite3`)**: emits `remote.file_transfer` artifacts (`category: "remote-access"`, `sensitivity: "private"`) and never leaks credentials from the `servers` table.
- Strictly offline (`network: false`), forbids XML DTDs, caps XML nodes (50,000) and nesting depth (64), rejects symlinks and oversized inputs, zeroizes secret buffers, and never reflects passwords or config values in errors, progress frames, or stderr.

## Verification

```bash
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/filezilla-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/filezilla-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate filezilla-recovery
```
