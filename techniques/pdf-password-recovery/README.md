# PDF password recovery

`org.martyrdom.document.pdf-password-recovery` is an **opt-in**, offline `martyrdom.plugin/v1` file worker for Standard Security Handler encrypted PDF documents:

- V1 / R2 (RC4-40)
- V2 / R3 (RC4-40 to RC4-128)
- V4 / R4 (AES-128-CBC and RC4-128)
- V5 / R5 (AES-256-CBC, legacy Adobe extension)
- V5 / R6 (AES-256-CBC, PDF 2.0 / ISO 32000-2 with SASLprep)

When authenticated decryption succeeds, the worker exports a verified, read-only plaintext `decrypted_copy` PDF (`application/pdf`) inside the coordinator-controlled `outputDirectory` so downstream Martyrdom analyzers (`document-metadata`, `pdf-revision-recovery`, and desktop OCR) can inspect it.

## Protocol

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"authorized-pdf","config":{"password":"exact password","outputDirectory":"/coordinator/controlled/output"}}
{"type":"input","input_id":"pdf-1","staged_path":"/coordinator/staged/report.pdf","metadata":{"source_path":"evidence/report.pdf"}}
{"type":"finish"}
```

- Start config fields (unknown properties rejected):
  - `password`: optional ephemeral string (`0..=1024` bytes, no NUL; zeroized on drop). Empty string `""` is allowed for permissions-only owner-locked PDFs.
  - `outputDirectory`: absolute path to an existing non-symlink directory owned by the coordinator (required when `password` is supplied or when decryption materializes a derived file).
  - `maxInputBytes`: optional integer between `1024` and `134217728` (default 128 MiB).
- Behavior by PDF state:
  - **Unencrypted PDF**: emits a state-only restricted `file.decrypted` artifact (`decryption_state: "not_encrypted"`, `materialized: false`) with zero derived files.
  - **Encrypted PDF with `password` omitted**: tries the empty user password `""` first (automatically unlocking permissions-only PDFs). If that fails, emits a state-only restricted `file.decrypted` artifact (`decryption_state: "secret_required"`, `pdf_encryption_version`, `pdf_encryption_revision`, `materialized: false`) with zero derived files.
  - **Authenticated decryption**: saves plaintext PDF via `create_new` (`0700` per-input directory, `0600` partial renamed to `0400` `recovered.pdf`), verifies the saved file reloads cleanly unencrypted with `%PDF-` header and page count, computes SHA-256, and emits both a restricted `file.decrypted` artifact (`decryption_state: "decrypted"`, `decryption_authenticated: true`, `pdf_encryption_version`, `pdf_encryption_revision`, `page_count`, `plaintext_sha256`, `materialized: true`) and a `derived_file` frame (`relationship: "decrypted_copy"`, `mime_type: "application/pdf"`).
  - **Wrong password**: fails closed with `AUTHENTICATION_FAILED`, leaves no output files behind, and never reflects the password in stdout, stderr, artifacts, or error messages.

## Security boundaries

- Enforces `%PDF-` header check, rejects symlinks (`O_NOFOLLOW | O_NONBLOCK` and `symlink_metadata`), rejects companion files, and cleans up per-input output directories on any error or cancellation.
- No password guessing, external executables, or network access.
- Hard limits: 128 MiB input PDF, 128 MiB decrypted PDF, 64 MiB per-stream decompression cap, 2 MiB inbound protocol frame, 64 MiB protocol output, and 300-second manifest timeout.

Run `CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/pdf-password-recovery/Cargo.toml --offline --all-targets` and `python3 scripts/techniques.py validate pdf-password-recovery`.
