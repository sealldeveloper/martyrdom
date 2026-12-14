# Technique packaging and coordinator policy

The API discovers technique packages from explicitly configured roots instead of a hard-coded parser list.

## Layout

```text
techniques-root/
  file-type/
    technique.json
    postmortem-file-type        # packaged layout, optional in development
    target/release/...          # development fallback
```

Set `POSTMORTEM_TECHNIQUE_ROOT` for an installed/package-managed root. Source builds also inspect the repository `techniques/` directory through `POSTMORTEM_TECHNIQUE_DEV_ROOT`; set that variable to an empty value to disable development discovery.

Only immediate child directories are inspected. Roots and package directories are canonicalized. Symlink manifests, duplicate IDs, unknown manifest fields, invalid selectors/output identifiers, network-enabled manifests, and executable paths containing traversal or directory components fail closed. Packages discovered outside the trusted built-in browser policy are always opt-in.

File-mode packages are runnable for directory and disk-image sources. Data-source-mode manifests advertise compatible source kinds but terminate at a dedicated `skipped/runner-unsupported` seam until a concrete source adapter exists. They are excluded from file candidate selection and never receive ordinary per-file protocol inputs. Plaso and Volatility currently advertise disk-image sources; integrity-style source modules advertise directory and disk-image sources. Artifact-mode manifests remain visible with no compatible source kinds until an artifact dependency/query runner exists.

## Binary resolution

Resolution order is:

1. `POSTMORTEM_TECHNIQUE_BIN_DIR/<program>` when the authoritative binary directory is configured;
2. `<package>/<program>`;
3. `<package>/target/release/<program>`;
4. `<package>/target/debug/<program>`;
5. a basename-only `PATH` lookup.

A missing program produces `skipped/runner-unavailable`; it never claims parser execution.

## Universal techniques and ordering

`POSTMORTEM_MAX_TECHNIQUE_INPUTS` and `POSTMORTEM_MAX_TECHNIQUE_STAGE_BYTES` are per-worker limits, not source-wide truncation limits. Universal selectors such as File Type Identification and Hash Lookup are partitioned into sequential bounded worker invocations. Each invocation receives a distinct protocol run ID, recorded as `provenance.workerRunId`, while the UI retains one module-run record for the selected manifest version.

File Type Identification has the first execution priority. Embedded extraction/carving producers run next, before Hash Lookup and later analysis stages, so imported children can flow through those downstream modules in the same plan. High-confidence (`confidence_score >= 80`) `file.type` artifacts from `org.postmortem.file.type` project a detected MIME into dedicated DuckDB columns. The acquisition/catalog MIME remains unchanged. Candidate selection is refreshed after this projection so MIME-dependent techniques can consume the byte-signature result in the same analysis plan.

Artifact validation is manifest-driven: every artifact requires an attributes object, a declared output type, and correctly typed category, sensitivity, timestamp, and provenance fields. This applies uniformly to browser and non-browser packages.

## Coordinator-owned resources

Technique workers do not choose arbitrary host resource paths. Hash Lookup reads optional configuration from:

- `POSTMORTEM_HASH_LOOKUP_CONFIG`, or
- `$POSTMORTEM_TECHNIQUE_RESOURCE_DIR/hash-lookup/config.json` when present.

The configuration and every `hashSets[].path` must be regular non-symlink files beneath `POSTMORTEM_TECHNIQUE_RESOURCE_DIR`. Relative hash-set paths resolve against that root; the coordinator canonicalizes them before writing the worker start frame.

Example:

```json
{
  "algorithms": ["sha256", "sha1", "md5"],
  "hashSets": [
    {
      "path": "hash-lookup/nsrl.txt",
      "name": "NSRL",
      "type": "known_good",
      "format": "auto"
    }
  ]
}
```

## Derived files and remaining unsupported boundaries

The coordinator accepts bounded `derived_file` frames for the first-party Embedded Extraction, PhotoRec and NTFS resident-recovery IDs, plus equivalent coordinator-owned deleted-recovery claims. It creates a private per-worker `outputDirectory`, verifies containment, symlink absence, size, SHA-256, quotas, depth and ancestor hashes, journals the import, transactionally stores the child/relationship, and recursively schedules compatible downstream techniques. `recovered_resident_file` is restricted to `org.postmortem.ntfs.resident-recovery`; this package recovers encrypted resident evidence and does not decrypt credentials. See [`DERIVED_FILE_INGEST.md`](DERIVED_FILE_INGEST.md).

PhotoRec remains terminally `skipped/allocation-range-unavailable` because the current TSK catalog/content boundary cannot supply verified contiguous filesystem-free-space ranges. It is never run against an entire image or deleted-file rows as a substitute.

`arrow_batch` frames remain unsupported and fail the worker invocation explicitly.
