# postmortem-image-gallery

Storage-neutral indexing and aggregation primitives for Postmortem's Autopsy-parity Image Gallery.

The crate owns no evidence handles, database connection, HTTP route, or image decoder. It provides the contract that those layers need:

- validated normalized image records with EXIF summaries, GPS, scores, tags, review state, exact/perceptual duplicate identity, and thumbnail revision;
- deterministic grouping by source, parent path, time bucket, media family, and duplicate cluster;
- stable sort ordering with the image ID as a final tie-breaker;
- opaque query-bound cursors and immutable watermarks;
- bounded source/type/review/tag facets;
- conflict-checked bulk review changes;
- cache identities that include evidence/content identity, orientation/metadata revision, target size, renderer version, and policy revision without exposing an evidence path.

## Safety and scaling

- Page size is capped at 500 and facets at 100 values per dimension.
- Query text is capped at 512 bytes, tags at 128 bytes, and bulk review at 2,000 IDs.
- Any ingest or review mutation advances the watermark. Old cursors fail with `SnapshotMismatch` rather than mixing snapshots.
- A cursor is bound to the exact filter/group/sort fingerprint.
- Thumbnail keys are for generated derivatives only. This crate never produces or references full-resolution image URLs.
- `upsert_batch` validates the complete batch before it commits and advances the in-memory watermark once.

The current index is an in-memory reference implementation. Production adapters should retain the cursor/watermark and query semantics over DuckDB or ClickHouse materializations rather than loading a case into this structure.

## Verification

```bash
cargo check --all-targets
cargo test --all-targets
cargo test --doc
cargo bench --no-run
```

`benches/query.rs` builds a 50,000-record fixture and exercises 100 bounded first-page queries. It is a regression harness, not a production database benchmark.
