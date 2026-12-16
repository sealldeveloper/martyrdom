# Android ADB backup recovery

`org.martyrdom.android.adb-backup-recovery` recovers legacy Android `adb backup` (`.ab`) containers offline. It supports header versions 1–5, unencrypted and `AES-256` backups, optional zlib compression, PBKDF2-HMAC-SHA1 master-key protection, and the version-1 historical 8-bit password derivation fallback.

The worker streams the recovered TAR to a coordinator-created `outputDirectory`. Plaintext and key material never appear in JSONL. It emits one restricted `file.decrypted` artifact and one `derived_file` claim with relationship `android_backup_tar`. The coordinator must explicitly allow that first-party relationship before integration.

## Ephemeral configuration

```json
{
  "password": "optional backup password",
  "outputDirectory": "/coordinator/private/run-output",
  "outputName": "android-backup.tar",
  "maxInputBytes": 4294967296,
  "maxOutputBytes": 8589934592,
  "maxPbkdfRounds": 1000000
}
```

`password` is required only for encrypted input. It must be delivered in the start frame through the ephemeral analysis-secret boundary, never persisted, logged, placed in argv, or replayed. Unknown configuration properties fail closed.

## Validation and bounds

- exact `ANDROID BACKUP` magic and canonical numeric header fields;
- versions 1–5 only; encryption is exactly `none` or `AES-256`;
- bounded header lines, salts, encrypted master-key blob, input, output and PBKDF rounds;
- AES-CBC PKCS#7 validation plus constant-time comparison of the Android master-key checksum;
- version-1 fallback only after the current derivation fails authentication;
- streaming AES and zlib processing with cancellation checks and no whole-backup buffering;
- TAR header checksum validation before committing output;
- fresh non-symlink per-input output directory and create-new partial file;
- partial output deletion on cancellation, bad password, malformed compression, invalid TAR, or any limit failure.

## Deliberate limits

This does not recover Android file-based/full-disk encryption, OEM/cloud backup formats, application-specific encrypted exports, or modern devices where `adb backup` was removed. It does not extract the TAR itself; downstream archive extraction or ALEAPP should consume the verified derived TAR.

## Development

```bash
cargo test --manifest-path crates/martyrdom-mobile-backup/Cargo.toml
cargo test --manifest-path techniques/android-adb-backup-recovery/Cargo.toml
python3 scripts/techniques.py validate
```
