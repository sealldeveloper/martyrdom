# Backup Container Recovery (`org.martyrdom.archive.backup-container-recovery`)

Standalone, opt-in Martyrdom forensic decryption technique for offline analysis and authenticated recovery of encrypted backup containers and backup keyfiles.

## Supported Formats

- **RAR5 (`*.rar`)**: Parses `HEAD_CRYPT` encrypted headers and `HEAD_FILE` `FHEXTRA_CRYPT` records (PBKDF2-HMAC-SHA256 with `kdf_count <= 24`, constant-time `pswcheck`), decrypts encrypted headers and stored (`method == 0`) encrypted members via AES-256-CBC, verifies CRC32 (and BLAKE2sp if present), and emits verified members as restricted `derived_file` (`decrypted_archive_member`). Compressed RAR5 LZ members are reported as verified metadata without writing partial files.
- **Age (`*.age`)**: Parses `age-encryption.org/v1` headers with `scrypt` recipients (`logN <= 20`), unwraps the file key with ChaCha20-Poly1305, verifies the header HMAC-SHA256 in constant time, and decrypts multi-chunk STREAM payloads into verified `derived_file` (`decrypted_copy`).
- **AESCrypt v2 (`*.aes`)**: Parses `AES\x02` headers and `CREATED_BY` extensions (including Duplicati archives), derives the wrapping key via 8,192 rounds of SHA-256 over UTF-16LE passphrase, verifies both header and payload HMAC-SHA256 in constant time, and decrypts into verified `derived_file` (`decrypted_copy`).
- **Restic keyfiles (`**/keys/*`)**: Parses scrypt JSON keyfiles, verifies Poly1305-AES MAC in constant time, validates master key structure in zeroized memory, and emits verified metadata without exposing raw master key bytes.
- **BorgBackup keyfiles (`**/borg/keys/*`, `**/config`)**: Parses `BORG_KEY` ASCII hex/MessagePack keyfiles and `[repository] key = ...` repokeys, derives KEK via PBKDF2-HMAC-SHA256 (`iterations <= 2_000_000`), verifies HMAC-SHA256 or keyed BLAKE2b digest in constant time, and emits verified metadata without exposing raw key bytes.

## Start Configuration Allowlist

- `backupPassword` (optional string, 1..=1024 bytes, no NUL): Ephemeral analyst-supplied passphrase. Omit to inspect headers and emit `decryption_status: "locked"` metadata only.
- `outputDirectory` (optional absolute directory path): Coordinator-controlled output root for verified derived files (`0700` per-input directory, `0400` committed files).
- `maxInputBytes` (optional integer, default and hard cap 512 MiB).
- `maxDerivedBytes` (optional integer, default and hard cap 256 MiB).
- `maxDerivedFiles` (optional integer, default and hard cap 1,000).
