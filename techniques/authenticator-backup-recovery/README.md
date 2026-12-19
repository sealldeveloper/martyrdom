# Authenticator backup recovery

`org.martyrdom.auth.backup-recovery` is an opt-in, bounded offline forensic technique for inspecting and decrypting mobile authenticator backup exports into `auth.totp_entry` artifacts.

## Supported formats

- **Aegis Authenticator** (`aegis-backup-*.json`, `aegis*.json`):
  - Plaintext JSON vaults (`header.slots: null`) and encrypted vaults (`type: 1` password slots).
  - Pure-Rust RFC 7914 scrypt (bounded `N <= 2^20`, `r <= 16`, `p <= 8`), AES-256-GCM master key unwrap, and AES-256-GCM database decryption.
  - Extracts TOTP, HOTP, Steam, and Yandex entries.
- **2FAS** (`*.2fas`):
  - Plaintext `services[]` and encrypted `servicesEncrypted` (`<b64_ct>:<b64_salt>:<b64_iv>`).
  - PBKDF2-HMAC-SHA256 (10,000 iterations) + AES-256-GCM authenticated decryption.
- **andOTP** (`otp_accounts*.json.aes`, `*.json.aes`):
  - Encrypted v2 (4-byte BE PBKDF2-HMAC-SHA1 iteration count bounded `<= 5,000,000` + 12-byte salt + 12-byte IV + AES-256-GCM) and v1 (12-byte IV + SHA-256 key + AES-256-GCM), as well as plaintext JSON arrays.
- **Ente Auth** (`ente_auth*.json`, `ente_auth*.txt`, `otpauth*.txt`):
  - Plaintext `otpauth://totp/...` and `otpauth://hotp/...` line-delimited exports.
  - Encrypted JSON exports using Argon2id (bounded `memLimit <= 256 MiB`, `opsLimit <= 16`) with authenticated XSalsa20-Poly1305 (`crypto_secretbox`) or XChaCha20-Poly1305 decryption.
- **Google Authenticator** (`otpauth-migration://offline?data=...`):
  - URL-decoded and Base64-decoded protobuf `MigrationPayload` wire parser with RFC 4648 Base32 secret encoding.

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected with `INVALID_CONFIG`):

- `authenticatorPassword` (optional string, 1..1024 bytes, no NUL; zeroized in memory and never reflected in stdout, stderr, progress, or error frames)
- `maxInputBytes` (optional integer, 1..33554432, default `33554432`)
- `maxRecords` (optional integer, 1..50000, default `10000`)

## Security boundaries

- Fully offline (`network: false`); performs no brute-force password guessing or external requests.
- Rejects symlinks, non-regular files, and oversized inputs via `symlink_metadata` and bounded reads.
- Enforces strict KDF work-factor bounds before deriving keys.
- Zeroizes passphrases, derived keys, master keys, decrypted plaintexts, TOTP secrets, and serialized protocol frame buffers.

## Verification

```bash
python3 scripts/techniques.py validate authenticator-backup-recovery
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/authenticator-backup-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/authenticator-backup-recovery/Cargo.toml --offline --locked --all-targets
```
