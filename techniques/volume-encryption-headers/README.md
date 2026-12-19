# Volume Encryption Header Analysis (LUKS / VeraCrypt)

Opt-in, offline, strictly read-only Martyrdom technique (`org.martyrdom.crypto.volume-headers`) for inspecting encrypted volume headers and verifying examiner-supplied passphrases without mounting or modifying evidence.

## Supported Formats

- **LUKS1** (`LUKS\xba\xbe`, version 1): parses the 592-byte binary header (cipher, mode, hash spec, key size, payload offset, UUID, PBKDF2 digest parameters, and all 8 keyslots). When `volumePassphrase` is supplied, verifies active keyslots using PBKDF2 + AES-XTS/AES-CBC-ESSIV/AES-CBC-plain64 decryption + LUKS anti-forensic AF-merge + constant-time PBKDF2 master-key digest verification.
- **LUKS2** (`LUKS\xba\xbe`, version 2): parses the 4096-byte binary header, verifies the header+JSON checksum (`sha256`, `sha512`, `sha1`), and extracts bounded JSON metadata (`keyslots`, `segments`, `digests`, `config`). When `volumePassphrase` is supplied, verifies active `pbkdf2`, `argon2id`, and `argon2i` keyslots with `aes-xts-plain64` / `aes-cbc-*` against LUKS2 PBKDF2 digests.
- **VeraCrypt & TrueCrypt** (`.hc`, `.tc`, `.vc`): without a passphrase, emits candidate metadata (`veracrypt_or_truecrypt_candidate`, `passphrase_status: "secret_required"`). When `volumePassphrase` is supplied, derives the 64-byte AES-256-XTS header key via PBKDF2-HMAC-SHA512 / SHA-256, decrypts the primary header (offset `0`) and optional hidden header (offset `65536`), and authenticates the `"VERA"` / `"TRUE"` magic together with both the header-field CRC-32 and key-area CRC-32 (96 bits total).

## Safety & Security Bounds

- **Bounded prefix I/O**: reads at most 16 MiB for LUKS keyslot areas or 131,072 bytes for VeraCrypt/TrueCrypt headers; never loads multi-gigabyte containers into memory.
- **Symlink rejection**: rejects symlinks and non-regular files (`O_NOFOLLOW | O_CLOEXEC` + `dev`/`ino` check on Unix).
- **KDF work-factor bounds**: PBKDF2 iterations `<= 5_000_000`, AF stripes `<= 4096`, Argon2 memory `<= 512 MiB`, Argon2 time `<= 100`, Argon2 lanes `<= 16`, VeraCrypt PIM `1..=5000`.
- **Zeroization & non-reflection**: passphrases, derived slot keys, decrypted keyslot material, and candidate master keys are wrapped in `Zeroizing` and dropped immediately; raw master keys and passphrases are never logged or emitted.

## Protocol & Configuration (`martyrdom.plugin/v1`)

Optional `start.config` keys:

- `volumePassphrase` (string, 1..=1024 bytes, no NUL): ephemeral examiner passphrase for verification.
- `veracryptPim` (integer, 1..=5000): optional VeraCrypt PIM (`15_000 + pim * 1_000` iterations).
- `volumeFormat` (`"auto" | "luks" | "veracrypt" | "truecrypt"`, default `"auto"`).
- `veracryptIterations` (integer, 1..=5_000_000): optional explicit PBKDF2 iteration count for VeraCrypt/TrueCrypt.
- `veracryptHash` (`"auto" | "sha512" | "sha256"`, default `"auto"`).
- `maxInputBytes` (integer, 512..=17_179_869_184).
- `maxHeaderBytes` (integer, 4096..=16_777_216).

Emits `crypto.volume_header` artifacts (`category: "encryption"`, `sensitivity: "restricted"`).
