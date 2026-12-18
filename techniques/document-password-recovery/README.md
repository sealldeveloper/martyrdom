# Authenticated OOXML password recovery

`org.martyrdom.document.password-recovery` is an **opt-in**, offline `martyrdom.plugin/v1` file worker for ECMA-376 Agile encrypted OOXML documents (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.xlsb`). It accepts one exact examiner-supplied password in the ephemeral start frame, verifies the password verifier hash and the mandatory `<dataIntegrity>` HMAC over the full `/EncryptedPackage` stream before exposing any plaintext, and writes the decrypted OOXML ZIP package as a restricted `decrypted_copy` below the coordinator-owned `outputDirectory`.

## Protocol

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"authorized-doc","config":{"password":"exact password","outputDirectory":"/coordinator/controlled/output"}}
{"type":"input","input_id":"doc-1","staged_path":"/coordinator/staged/report.docx","metadata":{"source_path":"evidence/report.docx"}}
{"type":"finish"}
```

- Start config fields: `password` (required, bounded string up to 1,024 bytes, no NUL), `outputDirectory` (required, existing non-symlink absolute directory owned by the coordinator), and optional `maxInputBytes` (1,024 to 33,554,432 bytes; default 32 MiB). Unknown properties are rejected.
- Input contract: regular non-symlink staged file between 1 KiB and `maxInputBytes`, zero companions, and `metadata.source_path` with a supported OOXML extension.
- Outputs: emits a `restricted` `file.decrypted` artifact (`category: file`, `attributes.format: "OOXML Agile"`) and a `derived_file` frame (`relationship: "decrypted_copy"`, read-only `recovered.<ext>` inside a fresh per-input `0700` directory).
- The supplied password is zeroized on drop and never reflected in stdout, stderr, artifacts, provenance, or error messages.

## Deliberate exclusions

- No Office 2007 Standard encryption (no payload MAC), legacy binary Office formats (`.doc`, `.xls`, `.ppt`), PDF encryption, or unauthenticated `<dataIntegrity>`-free containers.
- No password guessing, external helper executables, companion discovery, or network access.
- Hard limits: 32 MiB input, 64 MiB decrypted package, 64 KiB `EncryptionInfo`, 10,000,000 KDF spin count ceiling, 2 MiB inbound protocol frame, 64 MiB protocol output, and 300-second manifest timeout.

Run `cargo test --manifest-path techniques/document-password-recovery/Cargo.toml --offline --locked` for synthetic ECMA-376 Agile roundtrip, wrong-password, tampered-HMAC, unauthenticated-encryption, and protocol secret non-reflection tests.
