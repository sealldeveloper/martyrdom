# Encrypted Cloud Vault Recovery (`org.martyrdom.cloud.vault-recovery`)

Standalone, opt-in offline forensic analysis and authenticated decryption technique for encrypted cloud vaults:

- **Cryptomator (Format 6, 7, and 8)**:
  - Parses `vault.cryptomator` (compact JWS/JWT) and `masterkey.cryptomator` JSON metadata.
  - Without `vaultPassword`, emits locked `crypto.cloud_vault` inventory metadata (`vault_format`, `cipher_combo`, `scrypt_params`, `decryption_status: "locked"`).
  - With ephemeral `start.config.vaultPassword`, derives the 32-byte KEK via bounded pure-Rust RFC 7914 `scrypt` (`N <= 1 << 20`, `r <= 16`, `p <= 8`), unwraps `primaryMasterKey` and `hmacMasterKey` via pure-Rust RFC 3394 AES-256 KeyWrap, verifies `versionMac` and `vault.cryptomator` HS256 signature in constant time, decrypts `.c9r` filenames via pure-Rust RFC 5297 AES-SIV, and optionally decrypts Format 8 (`SIV_GCM`) and Format 7 (`SIV_CTRMAC`) `.c9r` file payloads into `outputDirectory` as `restricted` `derived_file` outputs (`relationship: "decrypted_copy"`).
- **EncFS (`.encfs6.xml` / `encfs6.xml`)**:
  - Parses `.encfs6.xml` with strict `roxmltree` (`allow_dtd: false`).
  - Without `vaultPassword`, emits locked `crypto.cloud_vault` inventory metadata (`cipher`, `key_size`, `block_size`, `kdf_iterations`, `decryption_status: "locked"`).
  - With ephemeral `vaultPassword`, derives user key+IV via bounded PBKDF2-HMAC-SHA1 (`<= 5_000_000` iterations), decrypts `encodedKeyData` using EncFS stream-mode AES/Blowfish CFB, and verifies the 32-bit HMAC-SHA1 volume-key checksum in constant time.

## Ephemeral Configuration (`start.config`)

Only the following keys are accepted:

- `vaultPassword` (optional string): ephemeral vault passphrase (zeroized after use, never logged or emitted).
- `outputDirectory` (optional string): existing absolute non-symlink directory for bounded decrypted `.c9r` copies.
- `maxInputBytes` (optional integer, `1..=67108864`): maximum input file size.
- `maxDerivedFiles` (optional integer, `1..=64`): maximum derived `.c9r` files per run.
- `maxDerivedBytes` (optional integer, `1..=67108864`): maximum total decrypted bytes written to `outputDirectory`.

## Security Guarantees

- `#![forbid(unsafe_code)]`, 100% offline (`network: false`).
- Raw master keys, volume keys, KEKs, file content keys, and passphrases are held in `Zeroizing` buffers and are never emitted in artifacts, warnings, or stderr.
- Rejects symlinks, non-regular files, XML DTDs, and path traversal in decrypted filenames.
