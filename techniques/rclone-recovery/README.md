# Rclone configuration and credential recovery

`org.martyrdom.cloud.rclone-recovery` is an opt-in offline forensic technique for recovering Rclone remote definitions and credentials from `rclone.conf` files (KAPE `Targets/Apps/RcloneConf.tkape`).

## Capabilities

- **Encrypted `rclone.conf` (`RCLONE_ENCRYPT_V0:`)**:
  - Detects encrypted Rclone configurations (`RCLONE_ENCRYPT_V0:` magic prefix, 16-byte salt, 24-byte nonce, and NaCl `secretbox` XSalsa20-Poly1305 ciphertext + 16-byte MAC tag).
  - Derives the 32-byte key offline via pure-Rust RFC 7914 scrypt (`N = 16384`, `r = 8`, `p = 1`, `dkLen = 32`) and verifies the Poly1305 authenticator in constant time before decrypting.
  - When no `rcloneConfigPassword` is provided for an encrypted configuration, emits a single `restricted` `cloud.rclone_remote` inventory artifact (`decryption_state: "secret_required"`, `config_encrypted: true`) with no secret fields.
  - When an incorrect password is provided, fails closed with `decryption_state: "decryption_failed"` and error code `DECRYPTION_FAILED` without emitting unauthenticated data.
- **`rclone obscure` password de-obscuration**:
  - Reverses Rclone's documented AES-256-CTR password obfuscation (`URL_SAFE_NO_PAD(iv[16] || ciphertext)`) on known obscured fields (`pass`, `password`, `password2`, `key_file_pass`, `crypt_pass`, `crypt_password`, `key_pass`, `user_pass`, `passphrase`) when `rcloneDeobscure` is enabled (default `true`).
- **Remote parsing and classification**:
  - Parses `[remote_name]` INI sections across cloud and transfer remote types (`s3`, `mega`, `b2`, `sftp`, `ftp`, `drive`, `onedrive`, `dropbox`, `webdav`, `crypt`, `azureblob`, `local`, etc.).
  - Classifies credential attributes in `attributes.secret_fields` with `sensitivity: "secret"` (or `"private"` when no secret attributes are present).

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `rcloneConfigPassword` (optional string, 1..1024 bytes, no NUL; zeroized in memory and never reflected in stdout, stderr, progress, or error frames)
- `rcloneDeobscure` (optional boolean, default `true`)
- `maxInputBytes` (optional integer, 1..16777216, default `16777216`)

## Security boundaries

- Fully offline (`network: false`); performs no password guessing, cloud API calls, or evidence mutation.
- Rejects symlinks, non-regular files, and oversized inputs via `symlink_metadata` and bounded reads.
- Zeroizes supplied passwords, raw input buffers, scrypt working memory, HSalsa20 subkeys, Poly1305 keys, decrypted plaintexts, and serialized protocol frame buffers.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/rclone-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/rclone-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate rclone-recovery
```
