# Deleted file recovery

`org.postmortem.filesystem.deleted-recovery` defines the fail-closed core contract for recovering named deleted filesystem records. It does **not** scan raw bytes, carve unallocated space, or open disk images itself.

## Current integration status

The API coordinator has a dedicated production branch for this data-source technique. It queries its own TSK catalog, plans each exact deleted stream through this library, materializes it through bounded container-aware `icat -r`, verifies the result through `verify_materialized_recovery`, and imports the `recovered_deleted_file` child through the journaled derived-file boundary.

The protocol executable still advertises `coordinator_materialization_required` and rejects direct image inputs with `COORDINATOR_MATERIALIZATION_REQUIRED`. This is intentional: production execution calls the library inside the trusted coordinator rather than giving a worker an ambient host evidence path.

## Implemented core

The Rust library provides:

- `plan_recovery` for one exact catalog record and data stream;
- `plan_recovery_batch` for count- and byte-bounded scheduling;
- `verify_materialized_recovery` for digest-bound output metadata, streaming SHA-256, exact-size checks, and `file.deleted_recovery` plus derived-file claims.

A selectable record must be:

- explicitly classified `deleted` by the filesystem catalog;
- a named regular file, never a directory, symlink, device, socket, FIFO, or filesystem metadata row;
- within configured and hard size, path, name, stream-count, batch-count, and aggregate-byte limits; and
- bound to exactly one data stream. Multiple NTFS data streams or duplicate stream identities require an exact `StreamIdentity`; otherwise selection fails closed.

The plan digest covers the complete selection request, including source object, filesystem identity and offset, metadata address and sequence, logical path, allocation state, size, and stream catalog. Output naming is deterministic and contains one normal path component.

## Coordinator integration

The production coordinator performs all of these steps:

1. Query its own TSK catalog for deleted, named regular-file records. Do not infer deletion from a missing host path.
2. Preserve the source object ID, filesystem ID, filesystem offset, metadata address/sequence, logical path, logical size, and every data-stream identity.
3. Call `plan_recovery` or `plan_recovery_batch` before reading content.
4. Materialize the selected stream through bounded `icat -r` with an explicit sector size, filesystem offset, container/split-image adapter, metadata address, and attribute selector. Do not pass an ambient evidence pathname to this worker.
5. Write only to the coordinator-created private output root and require the exact `output_relative_path` from the plan.
6. Call `verify_materialized_recovery` and then repeat the API's handle-native containment, no-symlink, regular-file, size, and streaming-hash verification at import time. The library's path check is defense in depth, not a replacement for race-safe coordinator verification.
7. Scope the central `recovered_deleted_file` relationship allowlist to this technique, persist the bounded `relationship_metadata`, and import the verified child through the existing journaled derived-file boundary.
8. Schedule ordinary selected file techniques against the derived child, not against the original deleted catalog row.

The coordinator must fail rather than guess when a container adapter cannot address the filesystem, the catalog has ambiguous streams, the reader cannot prove the selected stream, the output length differs from the logical stream length, or the selected record changed after planning.

## Contracts

- Plan contract: `schemas/deleted-recovery-plan-v1.json`
- Artifact contract: `schemas/file.deleted_recovery.json`
- Derived relationship: `recovered_deleted_file`
- Recovery method identifier: `coordinator_tsk_icat_recover_v1`

The artifact is marked `potentially-sensitive`. Recovered bytes are never embedded in protocol JSON.

## Bounds

Default policy:

- 4 GiB per candidate;
- 10,000 candidates per batch;
- 4 GiB aggregate planned output;
- 4,096-byte logical path;
- 255-byte original name.

Hard ceilings:

- 16 TiB per candidate and per batch;
- 100,000 candidates;
- 128 catalogued streams;
- 16 KiB logical path;
- 1,024-byte original name.

Zero-valued configured limits are clamped to a safe minimum rather than disabling a bound.

## Development

```bash
cargo test --all-targets
cargo check --all-targets
python3 ../../scripts/techniques.py validate deleted-file-recovery
```
