# Tier-2 Password Manager Recovery (`org.martyrdom.password.managers-tier2-recovery`)

Standalone, opt-in Martyrdom forensic technique (`martyrdom.plugin/v1`) for offline inspection and authenticated decryption of tier-2 password manager vaults:

- **KeePass 1.x (`.kdb`)**: Parses 124-byte KDB headers, runs bounded AES-256-ECB key transformation (`<= 10,000,000` rounds, optional keyfile), decrypts AES-256-CBC or Twofish-256-CBC payloads, verifies `SHA256(plaintext) == contents_hash` in constant time, and parses group/entry TLV records.
- **LastPass local vault (`LPAV` binary / base64 / `lpsession*`)**: Parses `LPAV`, `ITER`, `SHAR`, and `ACCT` chunks, derives keys with bounded PBKDF2-HMAC-SHA256 (`<= 2,000,000` rounds), decrypts AES-256-CBC (`!IV|CT`, `!b64(IV)|b64(CT)`, `!IV||CT`) and legacy AES-256-ECB fields, and fails closed on PKCS#7 or UTF-8 validation errors.
- **Dashlane (`.dash` / `dashlane*.json`)**: Parses Dashlane `.dash` / encrypted JSON / `KWC3` containers with PBKDF2-HMAC-SHA1, PBKDF2-HMAC-SHA256, or Argon2id, verifies HMAC-SHA256 in constant time before decrypting AES-256-CBC, and extracts `AUTHENTIFIANT`, `credentials`, and secure note entries.
- **Enpass (`vault.json` & `vault.enpassdb`)**: Parses `vault.json` metadata and verifies SQLCipher 3/4 `vault.enpassdb` databases (1024- or 4096-byte pages, PBKDF2-HMAC-SHA512/SHA1 bounded `<= 1,000,000` rounds) via constant-time Page 1 + full-database per-page HMAC verification and Page 1 SQLite header decryption.

## Ephemeral Configuration (`start.config`)

All configuration fields are optional; omitting credentials runs inventory-only mode (`decryption_status: "locked"`, `sensitivity: "private"`). Unknown keys are rejected with `INVALID_CONFIG`.

| Field | Type | Description |
| --- | --- | --- |
| `vaultPassword` | string | Ephemeral master passphrase (`<= 1024` bytes, no NUL). |
| `vaultEmail` | string | Account email salt for LastPass PBKDF2-HMAC-SHA256 (`<= 512` bytes). |
| `lastpassIterations` | integer | PBKDF2 iteration override for LastPass (`1..=2,000,000`). |
| `keyfileHex` | string | Optional hex-encoded KeePass 1.x keyfile bytes (`<= 64 KiB`). |
| `maxInputBytes` | integer | Per-file input size bound (`1..=67,108,864`). |
| `maxRecords` | integer | Maximum recovered entries emitted per vault (`1..=100,000`). |

## Security Properties

- Zero network access (`network: false`), strict 32 MiB output cap, responsive `cancel`.
- Symlinks and non-regular files are rejected (`symlink_metadata` + `O_NOFOLLOW` + inode verification).
- Passwords, keyfiles, derived keys, and decrypted buffers are wrapped in `Zeroizing` and never logged or reflected on errors.
