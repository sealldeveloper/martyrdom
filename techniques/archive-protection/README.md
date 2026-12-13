# Archive password protection

`org.postmortem.archive.protection` is an offline, read-only file worker that determines whether a ZIP/ZIP64, RAR4, RAR5, or 7-Zip archive is password/encryption protected. It never guesses a password, derives a key, decrypts a byte, or extracts archive content.

It emits one `analysis.archive_protection` artifact for each structurally valid supported archive. The status is deliberately three-valued:

- `encrypted`: structural encryption metadata is present;
- `not_encrypted`: the complete relevant header/index was parsed and no encryption metadata was present;
- `indeterminate`: the archive is valid enough to identify, but an encoded header using an unsupported non-encryption codec prevents a complete classification.

Malformed, truncated, split/multi-disk, excessive, or CRC-inconsistent archives fail closed with no artifact. A filename extension alone never creates a result.

## Relationship to encryption detection

The existing `org.postmortem.encryption.detection` technique is the broad discovery layer. It identifies positive structural encryption indicators across archives, encrypted documents, databases, disk containers, and generic high-entropy content, emitting `analysis.encryption_detected` or the deliberately weaker `analysis.encryption_suspected` result.

This worker is a separate archive-characterization layer rather than a replacement or second entropy detector. It adds information that a positive-signature scanner cannot safely provide:

- complete, bounded parsing of the relevant ZIP central directory, RAR block sequence, or 7-Zip header graph;
- an explicit three-valued archive result (`encrypted`, `not_encrypted`, or `indeterminate`), where a clear result is issued only after complete structural inspection;
- archive version, header-versus-file/data encryption scope, method characterization, entry/stream counts, completeness, and exact structural provenance;
- CRC, cross-header, offset, topology, and end-record validation before making a claim.

Consequently, an encrypted archive may legitimately produce both a broad `analysis.encryption_detected` discovery artifact and this richer `analysis.archive_protection` characterization artifact. They express different analytical claims and can be correlated by source object. This worker intentionally does **not** perform entropy analysis, document/database/container encryption detection, password recovery, or content decryption, avoiding duplication of the generic detector.

## Format behavior

### ZIP and ZIP64

The parser locates and validates the final EOCD, follows ZIP64 locator/EOCD records when sentinel fields require them, bounds and parses the complete central directory, validates every referenced local header, and rejects inconsistent encryption flags. It reports:

- traditional ZipCrypto through general-purpose bit 0;
- ZIP strong-encryption metadata through bit 6;
- WinZip AES-128/192/256 through a valid `0x9901` AES extra record and method 99;
- exact total, encrypted, and clear entry counts.

Split archives are rejected rather than partially classified. Member names and content are not emitted.

### RAR4 and RAR5

RAR block CRCs, lengths, and data bounds are checked. RAR4 main-header password flags, RAR4 file password flags, RAR5 encryption headers, and structurally validated RAR5 file-encryption extra records are recognized. When headers are encrypted, the artifact truthfully reports `headerEncrypted: true`, unknown entry counts, `complete: false`, and the reason entry enumeration is impossible. No encrypted-header ciphertext is scanned for plausible records.

### 7-Zip

The 32-byte signature header and next-header CRCs/bounds are verified. Native Header and EncodedHeader stream structures, folder topology, coder identifiers, digest maps, and file-count metadata are parsed within hard bounds. Clear LZMA/LZMA2 encoded headers are decoded in-process with a pure-Rust library only after their declared decoded size is proven to fit `maxHeaderBytes`; archive file data is never decoded. The 7-Zip AES256/SHA-256 coder ID (`06 f1 07 01`) distinguishes encrypted data streams and encrypted headers. Because solid folders and substreams do not permit a defensible entry-level encryption count without decoding archive content, encrypted 7-Zip archives report stream counts and leave encrypted/clear entry counts null. An encoded header using an unsupported codec remains `indeterminate`, never `not_encrypted`.

## Artifact fields

The artifact includes status, nullable `passwordProtected`, format/version, header-encryption state, nullable entry and stream counts, encryption method labels, completeness, explicit partial reasons, and structural byte-range provenance. It excludes passwords, salts, IVs, password-check values, entry names, comments, and payload bytes.

## Bounds and safety

Defaults (with hard validation on overrides):

- 8 GiB maximum input (64 GiB hard ceiling);
- 64 MiB maximum central/next/header structure (256 MiB hard ceiling);
- 100,000 entries/streams/folders (1,000,000 hard ceiling);
- 256 reported evidence ranges (4,096 hard ceiling);
- 16 MiB protocol output cap;
- symlink and non-regular staged paths rejected;
- cooperative cancellation checked before and during entry/block traversal.

ZIP central directories, 7-Zip next headers, and size-validated decoded 7-Zip headers are the only large buffered structures; RAR blocks are seek-skipped without reading file data. Selectors are bounded to 8 GiB. The worker uses no network and invokes no external process.

## Protocol example

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"archive-1","object_id":42,"staged_path":"/controlled/staging/archive.zip","metadata":{"source_path":"Users/Alice/archive.zip"}}
{"type":"finish"}
```

Representative artifact attributes:

```json
{
  "status": "encrypted",
  "passwordProtected": true,
  "archiveFormat": "zip",
  "formatVersion": "zip",
  "complete": true,
  "headerEncrypted": false,
  "entryCount": 1,
  "encryptedEntryCount": 1,
  "clearEntryCount": 0,
  "encryptedStreamCount": null,
  "encryptionMethods": ["winzip-aes-256"],
  "partialReasons": [],
  "classificationBasis": "archive structural metadata only; no password guessing, decryption, or extraction"
}
```

## Validation

```bash
./scripts/validate.sh
```

Synthetic fixtures cover clear ZIP/ZIP64, encrypted ZIP (ZipCrypto and AES), RAR4, RAR5, 7-Zip data encryption, and encrypted headers. Tests also cover protocol framing, malformed/truncated inputs, CRC failure, bounds, cancellation, symlink rejection, schema, and manifest constraints.

Read-only corpus checks (no passwords supplied) also classified:

- `24-Bsidesbang/birthdaycake/birthdaycake.zip` — encrypted, ZipCrypto, one entry;
- `24-SECedu/w2/secret.zip` — encrypted, WinZip AES-256, one entry;
- `25-uoftctf/decryptme/flag.rar` — encrypted RAR5 file record, matching `unrar lt`;
- `25-knight/secretfile/outguess.7z` — fully parsed and not encrypted;
- `25-knight/backdoorfile/kgTxzVkarOTkWMOZWRKa.7z` — bounded LZMA encoded-header decode, 3,088 entries, not encrypted;
- `25-l3ak/ghost-in-the-dark/Ghost.zip` — encrypted ZipCrypto archive, one entry;
- `25-r3ctf/batman/Azr43lKn1ght.7z` — bounded encoded-header decode, two entries and one AES data stream, encrypted;
- `25-l3ak/ghost-in-the-dark/g2tbgfjd58rjvito.7z` — bounded encoded-header decode, three clear entries, not encrypted.

No supplied live candidate required an `indeterminate` result after bounded LZMA/LZMA2 header support was added. The synthetic unsupported-coder fixture verifies that this state remains fail-safe and cannot become a false clear result.

Limitations: self-extracting archives whose format signature is not at offset zero, multi-volume archives, damaged-archive recovery, legacy non-RAR `rar` lookalikes, and encoded 7-Zip headers using unsupported codecs are intentionally unsupported.
