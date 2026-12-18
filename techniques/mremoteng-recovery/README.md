# mRemoteNG connection and credential recovery

`org.martyrdom.remote.mremoteng-recovery` is a standalone, opt-in offline forensic technique for recovering saved remote connections and encrypted credentials from mRemoteNG `confCons.xml` configuration files (KAPE `Targets/Apps/mRemoteNG.tkape`).

## Supported formats

- **Modern mRemoteNG v1.77+ (`ConfVersion >= 2.6`, `AES-256-GCM`)**:
  - Key derivation: `PBKDF2-HMAC-SHA1(password_utf8, salt[0..16], KdfIterations)` -> 32-byte AES-256 key (`KdfIterations` bounded to `1..=2_000_000`).
  - Wire layout: `[salt: 16B][nonce: 16B][ciphertext][tag: 16B]` (BouncyCastle 16-byte GCM nonce with `aad = salt`, plus fallback for empty AAD and 12-byte GCM nonces only when the 128-bit GCM tag authenticates).
  - Supports both per-node password encryption and `FullFileEncryption="true"`.
- **Legacy mRemoteNG v1.76 and earlier (`ConfVersion <= 2.5`, `AES-128-CBC`)**:
  - Key derivation: `MD5(password_utf8)` -> 16-byte AES-128 key.
  - Wire layout: `[iv: 16B][ciphertext]` with PKCS#7 padding.
  - Verified against the root `Protected` canary (`"ThisIsProtected"`) when present; marked `decryption_method: "mremoteng_legacy_aes128_cbc"` and `decryption_authenticated: false`.

## Ephemeral configuration and security boundaries

Accepted optional start configuration fields:

- `mremotengMasterPassword`: optional string (`1..=1024` bytes, no NUL characters; stored in `Zeroizing<String>`). When omitted, the worker tries mRemoteNG's documented static default key (`"mR3m"`) only when the `Protected` canary verifies (or for unverified legacy entries without a canary, requiring valid UTF-8 and marking `decryption_authenticated: false`). When a custom master password is required and not supplied, session metadata is emitted with `decryption_state: "secret_required"` and no password.
- `maxInputBytes`: optional unsigned integer (`1..=33554432`).

The worker operates strictly offline with no network access, password guessing, or brute force. XML parsing forbids DTDs, caps total XML nodes at 20,000, caps nesting depth at 64, rejects symlinks, bounds input files to 32 MiB, and never reflects supplied passwords, derived keys, or recovered secrets in errors, progress frames, or stderr.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/mremoteng-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/mremoteng-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate mremoteng-recovery
```
