# macOS Encrypted DMG Recovery (`org.martyrdom.apple.dmg-recovery`)

Standalone, opt-in Martyrdom forensic technique (`martyrdom.plugin/v1`) for bounded offline analysis, passphrase verification, and optional stream decryption of macOS encrypted disk images (`.dmg`, `.sparseimage`, and `.sparsebundle/token`).

## Supported Formats

- **Apple DMG v2 (`encrcdsa`)**: Header at offset `0` with big-endian key descriptor table, PBKDF2-HMAC-SHA1 key derivation (bounded to `<= 5,000,000` iterations), 3DES-EDE-CBC keyblob decryption with constant-time PKCS#7 validation, and AES-128-CBC / AES-256-CBC chunk decryption with per-chunk `HMAC-SHA1(hmac_key, BE32(chunk_idx))[0..16]` IVs.
- **Apple DMG v1 (`cdsaencr`)**: Trailer at `file_len - 512` (and legacy 1276-byte trailer fallback) with PBKDF2-HMAC-SHA1 key derivation, RFC 3217 CMS 3DES key unwrap with constant-time SHA-1 ICV verification, and AES-128-CBC chunk decryption.
- **Plain UDIF `.dmg` (`koly`)**: Unencrypted UDIF images without `encrcdsa`/`cdsaencr` headers are detected via the trailing 512-byte `koly` block and skipped cleanly without error.

## Configuration (`start.config`)

Strict allowlist:

- `dmgPassphrase` (optional string): Analyst-supplied passphrase for offline key unwrapping and chunk signature verification. Omitting it runs in read-only inventory mode (`decryption_status: "locked"`).
- `extractDecryptedDmg` (optional boolean, default `false`): When `true` alongside `outputDirectory` and a verified unlock, stream-decrypts all chunks into a restricted `<stem>.decrypted.dmg` `derived_file` (`relationship: "decrypted_copy"`).
- `outputDirectory` (optional string): Coordinator-controlled non-symlink output directory for decrypted copy export.
- `maxDerivedBytes` (optional integer, default `67108864` / 64 MiB): Upper byte bound for decrypted copy export.

## Outputs

- Emits `crypto.volume_header` (`category: "encryption"`, `sensitivity: "private"`) containing `volume_format`, `decryption_status`, `volume_uuid`, `cipher`, `key_bits`, `kdf_algorithm`, `kdf_iterations`, `block_size`, `data_size`, `data_offset`, `detected_inner_format`, `decrypted_copy_emitted`, and full `provenance`.
- Never emits passphrases or raw AES, 3DES, or HMAC-SHA1 keys in artifacts, derived files, logs, stdout, or stderr.
