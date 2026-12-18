# Password-protected ZIP recovery

`org.martyrdom.archive.password-recovery` is an **opt-in**, offline ZIP worker. It accepts one exact investigator-supplied password in the ephemeral start frame and recovers regular WinZip AES encrypted members. The supplied password is never emitted. It does not guess passwords, invoke ambient archive executables or contact the network. RAR, 7z, ZIP traditional ZipCrypto, encrypted filenames, links, non-ZIP files and unsupported ZIP encryption are **not** supported. Clear ZIP members belong to `embedded-extraction` and are not emitted here.

A successful member must pass the ZIP library's WinZip AES HMAC and stream/CRC integrity checks before the worker emits any artifacts or derived-file frames for that input. All selected AES members authenticate before **any** result is reported. Failed inputs remove their per-input temporary output directory. This path is a controlled, restricted derived-file export, **not** a plaintext archive written beside the evidence.

## Protocol

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"authorized-zip","config":{"password":"exact password","outputDirectory":"/coordinator/controlled/output"}}
{"type":"input","input_id":"zip-1","staged_path":"/coordinator/staged/archive.zip","metadata":{"source_path":"evidence/archive.zip"}}
{"type":"finish"}
```

`outputDirectory` must exist and be a trusted coordinator-owned directory. The worker creates a fresh per-input directory and never follows a user-supplied member path; filenames are sanitized, flattened, and prefixed with the member index. The `derived_file` relationship is **`decrypted_archive_member`**, which must be specifically allowlisted for this worker and imported as **Restricted** evidence with decrypted provenance. The worker's `file.embedded` artifact is likewise `restricted`. Never enable this technique without the API's restricted-derived-file import gate.

Hard limits: 512 MiB ZIP, 64 MiB per member, 256 MiB total, 10,000 central-directory entries, 200:1 declared expansion ratio for members above 1 MiB, 1,024-byte password, 2 MiB protocol input frame and 64 MiB output. Settings can reduce these ceilings through `maxInputBytes`, `maxMemberBytes`, `maxTotalExtractedBytes`, `maxMembers`, and `maxCompressionRatio`. The manifest enforces a 900-second timeout. Paths with traversal, absolute paths, control bytes or invalid UTF-8 are rejected; symlink/non-regular encrypted entries are rejected. Successful derived files are read-only, and failed extraction cleans up its per-input directory. The coordinator controls ancestor directories; the worker cannot make an attacker-controlled ancestor safe by itself.

The `zip` 9.0.5 crate's AES API cautions that its cryptography has not undergone an independent correctness review. This worker requires full stream consumption so the AES authentication code is checked, but that limitation remains. ZIP encryption cannot protect the central directory or member names; original source paths and recovered member names are therefore treated as restricted case evidence.

Run `cargo test --manifest-path techniques/archive-password-recovery/Cargo.toml` for synthetic AES-128/AES-256 tests, wrong-password cleanup, traversal, unencrypted input, malformed ZIP and entry limit. No external fixtures or real passwords are checked in.
