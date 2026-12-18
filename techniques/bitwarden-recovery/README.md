# Bitwarden local vault recovery

`org.martyrdom.password.bitwarden-recovery` is an opt-in, bounded offline forensic technique for decrypting and parsing Bitwarden Desktop local vaults (`data.json`, KAPE `Targets/Apps/Bitwarden.tkape`) and Bitwarden password-protected encrypted JSON exports (`bitwarden_encrypted_export_*.json`).

## Capabilities

- **Bitwarden Desktop `data.json`**:
  - Supports both modern multi-account layouts (`global_account_accounts` / `user_<uuid>_*`) and classic flat layouts (`<uuid>.profile`, `kdfConfig`, `keys.cryptoSymmetricKey.encrypted` or `encKey`, `data.ciphers.encrypted`).
  - Derives the 32-byte master key offline via PBKDF2-HMAC-SHA256 (`kdfType == 0`, salt = lowercase UTF-8 email) or Argon2id (`kdfType == 1`, salt = `SHA256(lowercase UTF-8 email)`), stretches it via HKDF-Expand-SHA256 (`enc\x01`, `mac\x01`), unwraps the 64-byte symmetric user key, and decrypts vault folders and cipher entries (`name`, `notes`, `login.*`, `card.*`, `identity.*`, `sshKey.*`, `fields[]`).
- **Bitwarden password-protected encrypted JSON exports**:
  - Parses `encrypted: true`, `passwordProtected: true`, `salt`, KDF parameters, `encKeyValidation_DO_NOT_EDIT`, and `data`.
  - Verifies `encKeyValidation_DO_NOT_EDIT` and decrypts `data` before parsing `items[]` and `folders[]`.
  - Also parses unencrypted Bitwarden JSON exports (`encrypted: false`) as `decryption_state: "plaintext"`.
- **Authenticated decryption (`EncString`)**:
  - Verifies HMAC-SHA256 over `iv || ct` in constant time BEFORE AES-256-CBC + PKCS#7 decryption for type `2` (`AesCbc256_HmacSha256_B64`).
  - Supports legacy type `0` (`AesCbc256_B64`) only when encountered in older vaults, explicitly setting `decryption_authenticated: false`.
- **Metadata-only inspection and fail-closed errors**:
  - When `bitwardenPassword` is omitted for an encrypted vault, emits a metadata-only `restricted` `vault.entry` (`decryption_state: "secret_required"`) containing `kdf_type`, `kdf_iterations`, and `cipher_count` (when visible).
  - Wrong passwords or tampered MACs fail closed with `decryption_state: "decryption_failed"` and `DECRYPTION_FAILED` without emitting unauthenticated plaintext.
- **Secret classification**:
  - Emits `vault.entry` artifacts (`category: "credential-access"`) with `sensitivity: "secret"` whenever sensitive fields are recovered and populates `attributes.secret_fields` with exact sensitive field names (`password`, `totp`, `notes`, `card_number`, `card_code`, `ssh_private_key`, `identity.ssn`, `identity.passport_number`, `identity.license_number`, `custom_fields`).

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `bitwardenPassword` (optional string, 1..1024 bytes, no NUL; zeroized in memory and never reflected in stdout, stderr, progress, or error frames)
- `bitwardenEmail` (optional string, 1..512 bytes, override when account email is not stored in `data.json`)
- `maxInputBytes` (optional integer, 1..67108864, default `67108864`)

## Security boundaries

- Fully offline (`network: false`); performs no password guessing, API calls, or evidence mutation.
- Enforces strict KDF DoS bounds (`PBKDF2` iterations `1..=5_000_000`; `Argon2id` memory `1..=512 MiB`, iterations `1..=100`, parallelism `1..=16`).
- Rejects symlinks, non-regular files, and oversized inputs via `symlink_metadata`, `O_NOFOLLOW` on Unix, and bounded reads.
- Zeroizes supplied passwords, raw input buffers, master/stretched/user keys, decrypted plaintexts, and serialized protocol frame buffers.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/bitwarden-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/bitwarden-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate bitwarden-recovery
```
