# 1Password OPVault and 1PUX Recovery (`org.martyrdom.password.onepassword-recovery`)

Standalone, opt-in Martyrdom forensic technique for offline authenticated 1Password OPVault (`profile.js` + `band_*.js` + optional `folders.js`) decryption and `.1pux` unencrypted export parsing.

## Protocol & Configuration

Speaks `martyrdom.plugin/v1` JSONL over stdin/stdout with zero network access (`network: false`).

Ephemeral `start.config` options:
- `onepasswordPassword` (optional string, `1..=1024` bytes, no NUL): master password for OPVault PBKDF2-HMAC-SHA512 key derivation. Held in `Zeroizing<String>` and never persisted or reflected in logs, stderr, or error frames.
- `maxInputBytes` (optional integer, `1..=134217728`): upper size bound for primary inputs.

## Cryptographic & Security Boundaries

- **OPVault (`profile.js` + companion `band_*.js` + `folders.js`)**:
  - Safely strips `var profile=...;`, `ld({...});`, and `loadFolders({...});` wrappers without executing JavaScript.
  - Enforces PBKDF2 iteration bounds (`1..=5_000_000`) before key derivation.
  - Derives 64-byte `(derived_enc, derived_mac)` via `PBKDF2-HMAC-SHA512`.
  - Verifies constant-time `HMAC-SHA256` before AES-256-CBC decryption on every `opdata01` blob (`masterKey`, `overviewKey`, folder overviews, item overviews `o`, item details `d`) and on every 112-byte item key (`k`).
  - Correctly handles OPVault left-padding (last `plaintext_len` bytes).
  - Without a password, emits a `private` state-only `vault.entry` with `decryption_state: "secret_required"`.
  - With a wrong password or invalid MAC, fails closed with `decryption_state: "decryption_failed"` and `DECRYPTION_FAILED`.
  - Enforces regular non-symlink file checks (`O_NOFOLLOW`) and same-folder companion provenance.
- **1PUX (`.1pux` ZIP export)**:
  - Bounds archive size, entry count (`<= 10_000`), member paths (rejects path traversal, backslashes, drive prefixes, control characters), and actual decompressed `export.data` size (`<= 64 MiB`).
  - Parses `accounts[].vaults[].items[]` without requiring a password.

## Emitted Artifacts

Emits `vault.entry` (`category: "credential-access"`):
- `sensitivity: "secret"` whenever any secret field is recovered (`attributes.secret_fields` lists the exact subset of `["password", "notes", "totp", "concealed_fields"]`).
- `sensitivity: "private"` for state-only (`secret_required`, `decryption_failed`) or non-secret entries (`secret_fields: []`).
