# AES file recovery

`org.postmortem.crypto.aes-recovery` is an explicitly selected, file-mode
`postmortem.plugin/v1` worker for recovering files when an investigator already
has authorized AES key and IV material. It does not discover, guess, derive, or
persist keys.

## Implemented boundary

- AES-128-CBC, AES-192-CBC, and AES-256-CBC.
- Mandatory PKCS#7 padding validation.
- Key and IV values encoded as `hex`, standard padded `base64`, or `utf8`.
- Streaming decryption with hard input/output limits and cooperative
  cancellation.
- Plaintext is written only below an existing, non-symlink
  coordinator-controlled `outputDirectory` into a fresh per-input directory.
- Partial output is deleted on cancellation, malformed ciphertext, invalid
  padding, size-limit failure, or digest mismatch.
- A `file.decrypted` metadata artifact and a `decrypted_copy` derived-file claim
  are emitted only after successful validation and atomic publication.
- Key and IV material is never placed in artifacts, derived claims, progress,
  warnings, or error text.

This worker never emits plaintext in JSONL. The materialized derived file is
marked `restricted`; downstream access must continue to use the evidence and
case authorization boundary.

## Start configuration

The start configuration must conform to `config.schema.json`. Example values
below are illustrative only:

```json
{
  "mode": "CBC",
  "padding": "PKCS7",
  "key": {"encoding": "hex", "value": "00112233445566778899aabbccddeeff"},
  "iv": {"encoding": "base64", "value": "AAECAwQFBgcICQoLDA0ODw=="},
  "outputDirectory": "/coordinator/controlled/run-output",
  "maxInputBytes": 536870912,
  "maxOutputBytes": 536870912,
  "expectedPlaintextSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

`outputName` may optionally provide one portable leaf name. Otherwise `.enc`,
`.encrypted`, or `.aes` is removed from the source leaf; unknown suffixes gain
`.decrypted`.

The decoded key must be 16, 24, or 32 bytes. The decoded IV must be exactly 16
bytes. Config parsing errors report only encoding or length problems and never
reflect supplied values.

## Integrity and wrong keys

CBC is not authenticated. PKCS#7 rejects malformed ciphertext and almost all
wrong key/IV attempts, but valid padding alone cannot cryptographically prove a
correct key. When `expectedPlaintextSha256` is omitted, the worker emits an
`UNAUTHENTICATED_CBC` warning and records `validation=pkcs7_only`.

For deterministic fail-closed key/IV validation, provide the expected plaintext
SHA-256. A mismatch deletes the partial output and emits no artifact or derived
claim. Where a known digest is unavailable, an investigator must validate the
result with an independent file-format or semantic technique rather than treat
padding as authenticity.

## Current coordinator integration seam

The package is deliberately **not production-runnable through the current API
coordinator yet**:

1. `apps/api/src/ingest.rs` currently accepts only `archive_member` and
   `carved_from_unallocated` derived relationships. After security review, the
   exact allowlist integration at the derived-claim validator is the one-line
   pattern addition:

   ```rust
   "archive_member" | "carved_from_unallocated" | "decrypted_copy"
   ```

   No existing relationship should be reused for decrypted output.
2. The coordinator's technique start configuration currently does not provide
   analyst-owned AES key/IV configuration to this package. A case-scoped secret
   input boundary is required; secrets must remain out of analysis-plan JSON,
   logs, artifacts, receipts, and replayable event payloads.
3. The technique is not in the trusted catalog policy and therefore remains
   disabled by default and requires explicit selection even after that seam is
   implemented.

Do not work around these controls by changing the relationship to
`archive_member`, embedding keys in manifests, or placing keys in filenames or
artifact metadata.

## Selection and limits

The manifest selects `.enc`, `.encrypted`, and `.aes` files up to 512 MiB. This
is intentionally narrow because encrypted content has no reliable universal
signature. The worker hard-caps input and output at 2 GiB, uses at most a small
streaming buffer, has no network access, rejects symlink/special-file inputs,
and refuses symlink output roots.

## Verification

```sh
cd techniques/aes-recovery
cargo test --all-targets
```

Tests cover key encodings, AES-CBC recovery, digest verification, secret
non-reflection, invalid padding/wrong keys, partial-output cleanup, cancellation,
controlled paths, protocol framing, and manifest bounds.
