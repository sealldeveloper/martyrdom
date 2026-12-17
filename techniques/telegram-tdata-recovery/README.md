# Telegram Desktop `tdata` Recovery (`org.martyrdom.chat.telegram-tdata-recovery`)

Standalone, opt-in, offline Martyrdom plugin (`martyrdom.plugin/v1`) for authenticated decryption and forensic parsing of Telegram Desktop `tdata` storage directories (KAPE `Targets/Apps/Telegram.tkape`).

## Scope

- **Primary input**: `key_datas` (inside `/tdata/` or up to depth 3 at a standalone `tdata` source root, max 16 MiB).
- **Validated same-`tdata` companions**:
  - Account key files (`D877F783D5D3EF8Cs`, `A7FDF864FBC10B77s`, `F8806DD0C461824Fs`, and `0`/`1` variants) containing `dbiMtpAuthorization` (`0x4B`) or legacy `0x02` streams.
  - Account map files (`<16hex>/map0`, `map1`, `maps`) containing `lsk*` file-key tables.
  - Application settings files (`settings0`, `settings1`, `settingss`) containing `dbi*` configuration blocks.
- **Output artifact**: `chat.telegram_tdata` (schema: `schemas/chat.telegram_tdata.v1.json`).

## Cryptographic Pipeline (Pure Rust, Offline)

1. **TDF$ Container Integrity**: Every TDF file is strictly authenticated before parsing via constant-time `MD5(payload || (payload.len() as u32 LE) || version_le || b"TDF$") == trailing_md5`.
2. **Passcode Key Derivation (`CreateLocalKey`)**:
   - Modern Telegram Desktop: `PBKDF2-HMAC-SHA512(SHA512(salt || passcode || salt), salt, iterations) -> 256 bytes` (`iterations = 1` when passcode is empty, `100_000` when non-empty).
   - Direct `PBKDF2-HMAC-SHA512(passcode, salt, iterations) -> 256 bytes`.
   - Bounded legacy fallback: `PBKDF2-HMAC-SHA1(passcode, salt, 1 | 4_000) -> 256 bytes`.
3. **Local Decryption (`decrypt_local`)**:
   - `prepareAES_oldMTP(auth_key_256, msg_key)` with `x = 8` (local storage direction).
   - Pure-Rust AES-256-IGE over `aes::Aes256`.
   - Constant-time authentication check `SHA1(plaintext)[0..16] == msg_key` before reading the `u32 LE` payload length prefix. Wrong passcodes fail closed with zero false positives.

## Ephemeral Configuration

Passed via the `start` frame `config` object and zeroized in memory:

- `telegramPasscode` (optional string, max 1024 bytes, no NUL):
  - When omitted (or empty), the plugin automatically attempts Telegram Desktop's default empty passcode `""`.
  - If empty passcode fails authentication, emits `chat.telegram_tdata` with `decryption_state: "secret_required"` and `tdf_version` (no secrets).
  - If a non-empty passcode fails authentication, emits `chat.telegram_tdata` with `decryption_state: "decryption_failed"`.
- `telegramRecoverAuthKeys` (optional bool, default `false`):
  - When `false`, recovers account user IDs, main DC ID, DC IDs, SHA-256 auth key fingerprints, map inventories, and settings (`sensitivity: "private"`) while withholding raw 256-byte MTProto session keys.
  - When `true`, emits recovered 256-byte DC auth keys as hex in `attributes.auth_keys` with `attributes.secret_fields: ["auth_keys"]` and `sensitivity: "secret"`.
- `maxInputBytes` (optional integer, `1..=16777216`): overrides the per-file byte cap within the 16 MiB hard limit.

## Security Boundaries

- Offline only (`network: false`), no external subprocesses, no persistent key material on disk.
- Rejects symlinks on primary inputs, companion files, and companion subdirectories.
- Requires `companion_source_paths` attribution for all staged companions and verifies every companion belongs to the same `tdata` directory as `key_datas`.
- Never reflects passcodes, invalid config values, or proxy passwords in stdout, stderr, errors, or non-secret artifact fields.
