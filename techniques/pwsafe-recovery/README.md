# Password Safe V3 recovery (.psafe3)

`org.martyrdom.password.pwsafe-recovery` is an opt-in, bounded offline forensic technique for authenticated decryption and entry extraction from Password Safe V3 (`.psafe3`) vaults.

## Capabilities

- **Password Safe V3 header and cryptographic verification**:
  - Validates the 152-byte `PWS3` header (`TAG`, 32-byte `SALT`, little-endian `ITER`, 32-byte `H(P')`, Twofish-ECB wrapped keys `B1..B4`, 16-byte `IV`), aligned body ciphertext, 16-byte EOF sentinel (`PWS3-EOFPWS3-EOF`), and trailing 32-byte HMAC-SHA256.
  - Enforces a work-factor DoS bound (`1 <= ITER <= 5_000_000`) before key stretching.
  - Derives the stretched key `P'` via iterative SHA-256 (`X_0 = SHA256(passphrase || SALT)`, `X_{i+1} = SHA256(X_i)`) with cooperative cancellation checks.
  - Verifies `SHA256(P') == H(P')` in constant time before unwrapping `K` and `L` via Twofish-ECB and decrypting the body in Twofish-CBC.
  - Computes `HMAC-SHA256(L, ...)` over all decrypted header and record field values and verifies the trailing 32-byte tag in constant time **before** emitting any `vault.entry` artifacts.
- **Entry extraction and classification**:
  - Parses V3 TLV header metadata (`database_version`, `database_uuid`, `database_name`, `last_saved_at`, `last_saved_by_app`) and record fields (`uuid`, `group`, `title`, `username`, `url`, `email`, `notes`, `password`, and Unix timestamps `ctime`, `pmtime`, `atime`, `xtime`, `rmtime` formatted as RFC 3339 UTC).
  - Emits `vault.entry` artifacts under `category: "credential-access"` with `sensitivity: "secret"` and `attributes.secret_fields` listing `"password"` and/or `"notes"` when present (or `sensitivity: "private"` when neither is present).
  - When `pwsafePassword` is omitted, emits a single metadata-only `vault.entry` artifact (`decryption_state: "secret_required"`, `decryption_authenticated: false`, `sensitivity: "restricted"`, `iterations`).

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `pwsafePassword` (optional string, 1..=1024 bytes, no NUL bytes; zeroized in memory and never reflected in stdout, stderr, progress, or error frames)
- `maxInputBytes` (optional integer, 1..=67108864, default `67108864`)

## Security boundaries

- Fully offline (`network: false`); performs no password guessing or evidence mutation.
- Rejects symlinks, non-regular files, and oversized inputs via `symlink_metadata`, regular-file verification, and bounded reads.
- Fails closed on wrong passphrases, tampered ciphertext, tampered HMAC tags, or excessive `ITER` counts without emitting unauthenticated records.
- Zeroizes supplied passphrases, stretched keys, unwrapped Twofish/HMAC keys, decrypted body buffers, sensitive entry fields, and serialized protocol frame buffers.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/pwsafe-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/pwsafe-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate pwsafe-recovery
```
