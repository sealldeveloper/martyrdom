# NTFS resident DPAPI evidence recovery

`org.postmortem.ntfs.resident-recovery` turns the WiFight resident-file recovery
into an opt-in, reusable file-mode technique. **No challenge directory, record
number, key GUID, username or output hash is hard-coded in the parser.**

## Supported recovery class

The current bounded slice scans captured `$MFT` / `.mft` files and recovers
allocated, base-record, unnamed resident DATA for structurally recognizable
DPAPI master-key files beneath validated `Microsoft/Protect/.../S-1-5-...`
paths. A GUID-looking filename alone is insufficient: the resident file header
must agree with the filename and the parent directory chain must validate.

It does not recover arbitrary resident content, deleted records, nonresident
clusters, ambiguous hard links, attribute-list extension records or files with
compressed/encrypted NTFS DATA flags. Those cases require additional modules or
the original volume, not guessed bytes. Master-key header recognition is not
cryptographic authentication of the encrypted payload.

**This recovers encrypted evidence files, not decrypted DPAPI keys or passwords.**
No LSA secrets are extracted, no password search occurs, no credentials are
validated online, and recovered bytes are never embedded in artifact JSON or
stderr. Subsequent decryption is a separate capability.

## Validation and provenance

- Validates record size, attribute bounds, sector/update-sequence consistency,
  resident lengths and UTF-16 filenames before using records.
- Restores NTFS update-sequence words **before** copying resident DATA. A raw
  byte slice crossing a sector trailer is not equivalent to recovered content.
- Validates every parent record's allocation/directory flags and reference
  sequence, rejects cycles/stale references/ambiguous parents, and stops only at
  the validated MFT root record.
- Emits `file.resident_recovery` with source SHA-256, original volume-relative
  path, record/sequence/attribute identity, offsets, fixup locations, parent
  chain, recovered size/hash and explicit `decrypted:false`.
- Emits a `recovered_resident_file` derived claim under the coordinator-owned
  output root. The source range covers the **entire FILE record**, not a false
  claim that fixup-restored bytes equal a contiguous raw source slice.
- The coordinator independently verifies file containment, symlinks, size,
  SHA-256, quotas and ancestry before durable child/relationship import.

Derived payloads use create-new 0600 files beneath 0700 subdirectories. Source
opens are read-only/no-follow, and Linux requires no-atime access. Originals
must remain immutable: metadata checks do not provide a full snapshot against
same-inode concurrent mutation.

## Protocol and limits

Start configuration accepts only:

```json
{"outputDirectory":"/private/coordinator/root","maxInputBytes":4294967296}
```

`outputDirectory` is mandatory, absolute, non-symlink and private. No host output
path is selected from evidence content. Canonical `source_path` or `sourcePath`
input metadata is required.

Hard limits: 4 GiB/input, 2,000,000 records, 1–64 KiB power-of-two FILE records,
512/4096-byte sectors, 64 parent links, 256 candidate files, 16 MiB recovered
bytes and 16 MiB protocol output. Paths are capped at 4096 bytes. Control frames
are capped at 64 KiB with a 16-command bounded queue. Cancellation is checked
between records and during parent traversal. Invalid FILE records and rejected
candidate paths are summarized as explicit warnings, not silently represented
as complete recovery of unsupported evidence. Candidate/output quota exhaustion
fails the invocation rather than truncating it silently.

## Verification

```bash
cargo test --locked --all-targets
cargo build --locked
python3 ../../scripts/techniques.py validate ntfs-resident-recovery
```

The opt-in real-corpus test cross-checks the independently recovered WiFight
record and SHA-256 without printing payload bytes:

```bash
POSTMORTEM_NTFS_RESIDENT_MFT='/path/to/original/$MFT' \
  cargo test --locked --test live_corpus -- --nocapture
```

A passing standalone parser test does not establish successful API derived-file
import. Record API build/test and end-to-end case results separately.
