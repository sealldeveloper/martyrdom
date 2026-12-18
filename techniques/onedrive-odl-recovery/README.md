# OneDrive ODL telemetry log recovery

`org.martyrdom.cloud.onedrive-odl-recovery` is an opt-in offline forensic technique for parsing Microsoft OneDrive ODL binary telemetry logs (`.odl`, `.odlgz`, `.aodl`, `.odlsent`) and de-obfuscating AES-128-CBC strings using the companion `general.keystore` (KAPE `Targets/Apps/OneDrive.tkape`).

## Capabilities

- **ODL v2 & v3 binary header and block parsing**:
  - Validates the 256-byte `EBFGONED` header, version (`2` or `3`), and bounded `onedrive_version` / `os_version` metadata strings.
  - Supports raw ODL data blocks and gzip-compressed payloads (`\x1f\x8b`, e.g., `.odlgz`) using pure-Rust `flate2` decompression with strict 128 MiB absolute and 100:1 expansion ratio zip-bomb caps.
  - Parses both v2 (28-byte, 56-byte, and 64-byte headers) and v3 (28-byte and 32-byte headers) `0xCCDDEEFF` blocks, extracting RFC 3339 UTC timestamps, `code_file`, `code_func`, `flags`, `raw_params`, readable strings, file paths, and URLs.
- **AES-128-CBC string de-obfuscation (`general.keystore`)**:
  - Loads an optional staged companion `general.keystore` from the same directory as the ODL file (validated via `companion_source_paths`) or ephemeral key material provided in `start.config`.
  - Supports both JSON array (`[{"Key":"<base64>","Version":...}]`) and single-object (`{"Key":"<base64>"}`) keystore formats.
  - Decrypts Base64-encoded and raw 16-byte-aligned AES-128-CBC (and AES-256-CBC) ciphertexts using an all-zero 16-byte IV and strict PKCS#7 padding validation, decoding clean printable UTF-8 or UTF-16LE filenames and paths.
  - When no keystore is supplied, emits all unobfuscated ODL events cleanly with `deobfuscation_state: "keystore_missing"`.

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `onedriveKeyHex` (optional hex string, 32 or 64 hex characters; zeroized in memory and never echoed)
- `onedriveKeystoreJson` (optional JSON string matching `general.keystore`, 1..65536 bytes, no NUL; zeroized in memory and never echoed)
- `maxInputBytes` (optional integer, 1..67108864, default `67108864`)
- `maxEvents` (optional integer, 1..100000, default `50000`)

## Security boundaries

- Fully offline (`network: false`); performs no network calls or evidence mutation.
- Rejects symlinks, non-regular files, oversized inputs, cross-directory or duplicate `general.keystore` companions, and zip-bomb gzip streams.
- Zeroizes inbound protocol lines, raw file buffers, keystore key material, decrypted scratch buffers, and outbound serialized frame buffers.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/onedrive-odl-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/onedrive-odl-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate onedrive-odl-recovery
```
