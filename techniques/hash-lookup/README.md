# Hash lookup technique

`org.postmortem.hash.lookup` is a read-only `postmortem.plugin/v1` worker for streaming file hashes and known-file classification. It follows the examiner-facing behavior of Autopsy 4.23's Hash Lookup module while keeping the Postmortem worker boundary explicit and bounded.

## Behavior

For every coordinator-staged regular file, the worker calculates MD5, SHA-1 and SHA-256 in one streaming pass (all three are enabled by default). It emits:

- `file.hash` (`category: data`) with the calculated digests, byte size, aggregate known status and hit count;
- one `analysis.hash_set_hit` (`category: analysis`) per matching configured set, with set identity, classification, content digest, format, entry locator and all matching algorithms.

Versioned JSON Schemas for both artifact envelopes are included under `schemas/`.

Status precedence is `notable` (known bad), then `no_change`, then `known` (known good), then `unknown`. Multiple matching algorithms in the same set are deliberately collapsed into one analysis result.

Autopsy 4.23 calculates MD5 for set lookup and also calculates SHA-256. This worker additionally calculates SHA-1 and can look up MD5, SHA-1 or SHA-256 when the imported set contains them. That extension is explicit in every hit's `matched_algorithms` field.

## Supported hash-set resources

The start configuration accepts bounded, coordinator-authorized local resource files:

- plain text: hash at the beginning of a line, `md5sum`/`sha*sum`, md5deep-style, `hash,comment`, and common BSD-style output;
- generic CSV with `MD5`, `SHA-1`, `SHA-256`, or `hash` columns;
- NIST NSRL CSV;
- HashKeeper `.hsh` CSV;
- Sleuth Kit `hfind` MD5/SHA-1 `.idx` text indexes (the original database is not required for membership lookup);
- Autopsy/Sleuth Kit SQLite `.kdb` databases with binary `hashes.md5`, `hashes.sha1`, and `hashes.sha2_256` values;
- documented EnCase 6-era binary `.hash` libraries containing MD5 records.

Auto-detection uses file signatures, well-known headers, and extensions. Unsupported or malformed resource files fail the start instead of silently classifying evidence incorrectly.

## Start configuration

```json
{
  "algorithms": ["md5", "sha1", "sha256"],
  "hashSets": [
    {
      "path": "/worker/resources/nsrl.kdb",
      "name": "NIST NSRL",
      "type": "known_good",
      "format": "auto",
      "version": "2025.03.1",
      "sourceOrganization": "NIST",
      "includeComments": false
    },
    {
      "path": "/worker/resources/incident-iocs.txt",
      "name": "Incident indicators",
      "type": "known_bad",
      "format": "text"
    }
  ],
  "maxInputBytes": 1099511627776,
  "maxHashSetBytes": 536870912,
  "maxTotalHashSetBytes": 1073741824,
  "maxHashEntries": 2000000,
  "maxHitsPerInput": 4096,
  "readBufferBytes": 1048576,
  "progressBytes": 67108864,
  "artifactBatchSize": 128,
  "includeComments": false,
  "maxCommentBytes": 4096,
  "emitHashArtifact": true
}
```

Every set requires an examiner-controlled `name`; the worker never derives an output label from the resource path. Accepted set types are `known_good`/`known`, `known_bad`/`notable`, and `no_change`. Resource paths are never emitted. Set provenance uses the display name, format, optional version/organization, a SHA-256 digest of the set file, and an entry locator. Comments and source filenames from hash databases are excluded by default; an examiner must explicitly enable bounded comment output. Hits containing a comment are classified `private`.

## Resource and safety contract

- Evidence and hash-set files are opened read-only and symlinks/non-regular files are rejected.
- Evidence is processed in bounded buffers; file contents are never copied into artifacts or logs.
- Hash-set bytes, total bytes, entries, hits, one-MiB physical line/CSV record length, per-comment length, a 16-MiB per-set comment budget, output bytes, and artifact batch size are bounded.
- Cancellation is checked while catalog resources and evidence files are streamed.
- The normalized catalog is sorted and deduplicated, providing deterministic binary-range lookup without per-file reparsing.
- No network access is requested.

JSON artifact frames are appropriate because hash lookup is low-volume (normally one file-hash artifact plus a small number of set hits). The worker still submits artifacts to its sink in configurable batches; the coordinator remains responsible for transactional database batching.

## Integration requirements

This package intentionally does not modify the shared coordinator. To make it selectable, the coordinator must:

1. bundle and validate `technique.json`, register the crate directory/executable, and expose `file.hash` plus `analysis.hash_set_hit`;
2. provide an explicit hash-set configuration UI/API and copy or mount approved set resources into the worker sandbox;
3. pass that configuration in the protocol `start` frame (the current generic runner only passes `maxInputBytes`);
4. enable it only when the examiner selects an ingest profile, because its selector intentionally applies to every regular file;
5. add result-tree/table handling for known status and hash-set-hit analysis results.

## References

- Autopsy 4.23 Hash Lookup: <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/hash_db_page.html>
- Sleuth Kit hash database schema: <https://github.com/sleuthkit/wiki.sleuthkit.org/blob/main/HashDB-Schema.md>
- Sleuth Kit `hfind`: <https://www.sleuthkit.org/sleuthkit/man/hfind.html>

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```
