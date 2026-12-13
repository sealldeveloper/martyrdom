# Data source integrity technique

`org.postmortem.data-source.integrity` is a read-only `postmortem.plugin/v1` data-source worker for calculating and verifying acquisition hashes. It follows the examiner-facing behavior of Autopsy 4.23's Data Source Integrity module:

- when a data source has associated hashes (examiner-entered or supplied from acquisition metadata such as E01 metadata), verify them;
- when it has no associated hashes, calculate hashes for later review;
- make a failed verification durable as an analysis result rather than relying only on a transient notification.

Autopsy allows its calculate and verify behaviors to be enabled independently and treats disabling both as a startup error. This worker mirrors that with `calculateMissing` and `verifyExisting`; both default to `true`, and both cannot be disabled at once.

Reference: [Autopsy 4.23 Data Source Integrity](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/data_source_integrity_page.html).

## Outputs

A completed input emits:

- one `data_source.hash` (`category: data`) containing the calculated MD5, SHA-1 and SHA-256 values, byte size, ordered segment manifest digest, hash scope, aggregate verification status and checkpoint-resume state;
- one `analysis.data_source_integrity` (`category: analysis`) per enabled algorithm, with typed status `pass`, `fail`, or `missing_expected`, computed/stored values, expected-hash source and a notable flag for failures.

Pass results can be suppressed with `emitPassResults:false`; durable failures are never suppressed. Missing expected-hash results may be suppressed with `emitMissingResults:false`, while the calculated values remain in `data_source.hash`. JSON Schemas are in `schemas/`.

MD5 and SHA-1 are included for acquisition-tool interoperability. They are collision-broken and must not be treated as adversarial cryptographic proof. SHA-256 is calculated by default.

## Input and expected hashes

The coordinator invokes this **data-source mode** technique once per source. The input frame's `staged_path` is the source or first segment, and `companions` contains remaining split-image segments. All paths must be read-only staged regular files; symlinks, directories and devices are rejected.

Expected hashes may be supplied in start configuration:

```json
{
  "expectedHashes": {
    "md5": {"value": "...32 hex...", "source": "examiner"},
    "sha1": "...40 hex...",
    "sha256": {"value": "...64 hex...", "source": "acquisition report"}
  },
  "expectedHashSource": "examiner_supplied"
}
```

They may also be supplied per input as `metadata.expected_hashes` / `expectedHashes` or `metadata.acquisition_hashes` / `acquisitionHashes`. Direct `metadata.md5`, `sha1`, and `sha256` values are accepted for coordinator compatibility. Values are normalized to lower-case hex. Conflicting values from two sources fail closed with `EXPECTED_HASH_CONFLICT`; one source never silently overrides another.

## Split-image ordering

The worker never hashes companions in caller-provided order without validation:

- raw split images (`.001`, `.002`, ...) are grouped by stem, sorted numerically, and required to start at 1 with no gaps;
- EWF-style (`.E01` ... `.E99`, `.EAA` ...) and logical-EWF (`.L01` ...) suffixes are sorted and checked for gaps;
- arbitrary staged names require `metadata.segment_order`, an array containing each original input index exactly once (index `0` is `staged_path`, then companions), or unique names from `segmentSourcePaths`;
- `metadata.segmentSourcePaths` supplies safe evidence-facing names without exposing sandbox staging paths.

For numeric raw splits, the calculated digest is over the byte concatenation in canonical segment order.

**EWF scope limitation:** hashing the bytes of `.E01`/`.E02` containers is not the same as hashing the uncompressed logical image stream described by an embedded acquisition hash. If EWF containers are passed directly, the default scope is `container_segments` and the worker emits `EWF_CONTAINER_HASH_SCOPE`. To verify an EWF embedded hash, the coordinator must expose the logical image stream (or a TSK/libewf-backed read view) and set `metadata.hash_scope` to `logical_data_source`. The worker does not claim to decode EWF containers itself.

## Progress, cancellation, and resumable checkpoints

Hashing is a single streaming pass with a bounded buffer. Progress frames report global bytes completed and total bytes. The protocol-reader thread sets cancellation immediately; the hashing loop checks between reads and emits a typed `CANCELLED` error plus a clean completion frame.

When `checkpointPath` points to a coordinator-authorized private output file, the worker atomically writes versioned resumable checkpoints at `checkpointBytes` intervals and on cancellation/finalization. A checkpoint binds:

- plugin and checkpoint format versions;
- source identity and hash scope;
- enabled algorithms;
- a digest of ordered segment names, sizes, modification times, and staged file identities;
- exact global/segment byte offsets;
- RustCrypto serialized MD5/SHA-1/SHA-256 state;
- a corruption-detection SHA-256 checksum.

Checkpoint files are created mode `0600` on Unix and never emitted on stdout. Serialized digest state can contain up to one partial hash block of evidence, so checkpoint files are classified restricted and must remain inside the coordinator's private sandbox. Protocol `checkpoint` frames expose only a checksum-derived checkpoint ID and byte position. A stale, corrupt, differently ordered or differently configured checkpoint fails closed. Successful runs delete the checkpoint by default; set `removeCheckpointOnSuccess:false` for testing or managed retention.

## Configuration

```json
{
  "algorithms": ["md5", "sha1", "sha256"],
  "verifyExisting": true,
  "calculateMissing": true,
  "expectedHashes": {},
  "expectedHashSource": "examiner_supplied",
  "maxInputBytes": 17592186044416,
  "readBufferBytes": 1048576,
  "progressBytes": 67108864,
  "checkpointBytes": 268435456,
  "checkpointPath": "/worker/output/data-source-integrity.checkpoint",
  "resumeFromCheckpoint": true,
  "removeCheckpointOnSuccess": true,
  "emitPassResults": true,
  "emitMissingResults": true
}
```

Hard bounds: 16 TiB source bytes, 16,384 segments, 4 KiB–16 MiB read buffers, 256 KiB checkpoint file, 16 MiB protocol output. Evidence is opened read-only and never copied into artifacts or logs.

## Integration requirements

This package intentionally changes only `techniques/data-source-integrity/**`. Coordinator integration must:

1. bundle `technique.json` and resolve `postmortem-data-source-integrity`;
2. schedule it once per directory/disk-image data source rather than once per file (the manifest selector is a schema-required placeholder for data-source mode);
3. expose the logical data-source read stream for container formats when acquisition hashes describe logical bytes;
4. pass all split segments together with canonical evidence names, optional explicit ordering, expected/acquisition hashes, and hash scope;
5. allocate a private checkpoint path inside the worker's writable sandbox and retain it only when resumption is desired;
6. register `data_source.hash` and `analysis.data_source_integrity`, showing failed analysis results as notable.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
python3 - <<'PY'
import json
from jsonschema import Draft202012Validator
schema=json.load(open('../manifest.schema.json'))
manifest=json.load(open('technique.json'))
Draft202012Validator(schema).validate(manifest)
PY
```
