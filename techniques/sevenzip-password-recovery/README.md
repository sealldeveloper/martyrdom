# Encrypted 7-Zip (.7z) recovery

`org.martyrdom.archive.sevenzip-recovery` is an **opt-in**, offline, pure-Rust 7-Zip (`.7z`) recovery worker. It inspects 7-Zip archives protected with 7zAES (`06 F1 07 01`, SHA-256 iterated KDF + AES-256-CBC) with either plain/compressed headers (`kHeader` / unencrypted `kEncodedHeader`) or encrypted headers (`kEncodedHeader` with 7zAES), and recovers CRC32-verified members using an exact investigator-supplied password in the ephemeral `start` frame.

The supplied password is zeroized in memory and never emitted in stdout, stderr, artifacts, or error messages. The worker does not guess passwords, invoke external `7z` executables, or contact the network.

## Supported Codecs and Fail-Closed Boundaries

- **Encryption**: 7zAES (`06 F1 07 01`, SHA-256 iterated KDF with `num_cycles_power <= 24` DoS ceiling + AES-256-CBC).
- **Compression**: Copy (`00`), LZMA (`03 01 01`), LZMA2 (`21`), and Deflate (`04 01 08`).
- **Unsupported**: BZip2, PPMd, BCJ/BCJ2, multi-stream coders, external data streams, symlinks, Windows reparse points, non-regular entries, and unencrypted archives fail closed with `UNSUPPORTED_ARCHIVE`.
- **Mandatory CRC32 Verification**: Both signature-header CRCs (`StartHeaderCRC` and `NextHeaderCRC`) are verified strictly. Every extracted member must have a declared header/folder CRC32 and pass CRC32 verification before being committed to disk or reported. If any member fails authentication or integrity checks, the entire per-input output directory is deleted so zero files remain on disk.

## Protocol

Inspection without a password emits a single restricted state-only `file.embedded` artifact with `decryption_state: "secret_required"` (including `header_encrypted` and `kdf_cycles_power`) and no `derived_file` frames:

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"inspect-7z","config":{}}
{"type":"input","input_id":"sevenz-1","staged_path":"/coordinator/staged/vault.7z","metadata":{"source_path":"evidence/vault.7z"}}
{"type":"finish"}
```

Authenticated recovery with an exact password and coordinator-controlled `outputDirectory`:

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"authorized-7z","config":{"password":"exact password","outputDirectory":"/coordinator/controlled/output"}}
{"type":"input","input_id":"sevenz-1","staged_path":"/coordinator/staged/vault.7z","metadata":{"source_path":"evidence/vault.7z"}}
{"type":"finish"}
```

`outputDirectory` must exist, be an absolute path, and not be a symlink. The worker creates a fresh per-input directory (`0700`) and writes read-only (`0400`) flattened, sanitized filenames (`<index>-<leaf>`). The `derived_file` relationship is **`decrypted_archive_member`** and emitted `file.embedded` artifacts are marked `sensitivity: "restricted"`.

## Hard Limits

- 512 MiB input archive (`maxInputBytes`)
- 64 MiB per member (`maxMemberBytes`)
- 256 MiB total extracted bytes (`maxTotalExtractedBytes`)
- 10,000 members (`maxMembers`)
- 200:1 expansion ratio for members or folders above 1 MiB (`maxCompressionRatio`)
- 7zAES KDF `num_cycles_power <= 24` (16,777,216 SHA-256 iterations)
- 128 MiB maximum LZMA/LZMA2 dictionary size / 256 MiB codec memory cap
- 1..=1,024-byte password (no NUL bytes)
- 2 MiB protocol input frame and 64 MiB stdout output cap
- 900-second manifest timeout and cooperative cancellation (checked every 4,096 KDF iterations and per I/O chunk)

## Testing

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/sevenzip-password-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate sevenzip-password-recovery
```
