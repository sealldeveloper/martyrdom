# Windows Defender Quarantine Recovery (`org.martyrdom.windows.defender-quarantine`)

Standalone, offline, opt-in Martyrdom forensic technique package for decrypting and parsing Windows Defender Quarantine artifacts (`ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{GUID}` and `Quarantine/ResourceData/<2hex>/<sha1>`).

## Supported Formats

- **Quarantine `Entries/{GUID}`**:
  - RC4-decrypted with Microsoft Defender's documented 256-byte key (`MSE_KEY`) using full 256-byte KSA (no modulo truncation).
  - Validates the 60-byte (`0x3C`) container header (`0x00000B0B`, `data1_len` at `0x28`, `data2_len` at `0x2C`).
  - Parses `data1`: mixed-endian `detection_guid`, Windows FILETIME `detection_time` (converted to RFC 3339 UTC), `threat_id`, and NUL-terminated `threat_name`.
  - Parses `data2`: entry offset table, UTF-16LE `original_path` (stripping `\\?\` / `\\?\UNC\` extended path prefixes), `entry_type` (`file`, `regkey`, etc.), and nested 20-byte `resource_sha1` linking to `ResourceData/<2HEX>/<SHA1>`.
- **Quarantine `ResourceData/<2hex>/<sha1>`**:
  - Stream-decrypted with Defender's 256-byte RC4 key.
  - Validates the 60-byte (`0x3C`) header (`sd_len` at `0x28`, `mal_len` at `0x2C`), skips the security descriptor section, detects optional inner `0x28` or `0x38` metadata blocks (`original_file_size: u64 LE`), and streams the decrypted sample bytes to compute `sample_sha256` and `sample_size`.

## Protocol & Safe-by-Default Sample Handling

Speaks `martyrdom.plugin/v1` JSONL over stdin/stdout and emits Restricted `windows.defender_quarantine` artifacts (`category: "malware"`, `sensitivity: "restricted"`):

- **Default (`extractQuarantinedSample: false`)**: Computes `sample_sha256` and `sample_size` in streaming memory (zeroized on drop) and emits metadata and hashes only. No quarantined malware bytes are written to disk, even if `outputDirectory` is supplied.
- **Opt-in extraction (`extractQuarantinedSample: true` AND `outputDirectory` supplied)**: Writes the decrypted sample as a non-executable `0400` read-only file with a `.quarantined` suffix inside a fresh `0700` per-input directory using `create_new`, verifies SHA-256, and emits a Restricted `derived_file` frame (`relationship: "defender_quarantine_sample"`).
- Additional `start.config` bounds: `maxInputBytes` (up to 128 MiB), `maxDerivedBytes` (up to 128 MiB), `maxEntriesRecords` (default 4,096, hard cap 16,384).

## Security Boundaries

- Offline only (`network: false`), `#![forbid(unsafe_code)]`, zero external processes.
- Zeroizes RC4 state (`S`-box and indices) and decrypted plaintext buffers on drop via `zeroize`.
- Rejects symlink staged inputs and symlink or relative `outputDirectory` paths.
- Fails closed on invalid magic, truncated headers or sections, integer overflows, or malformed strings, and cleans up partial files on error or cancellation.
