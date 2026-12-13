# postmortem-source-summary

Storage-neutral contracts for an Autopsy-style Data Source Summary.

The crate deliberately models a summary as one immutable, watermark-pinned snapshot. `read_snapshot` performs at most two store calls:

1. read the current source watermark;
2. unless the caller's opaque `ifNoneMatch` token is current, load one materialized snapshot pinned to that watermark.

This prevents a UI from issuing one query per card and accidentally mixing counts from different ingest commits. Every facet is bounded to 4–64 returned values and reports its distinct total, grouped observation count, and truncation state. Unsigned 64-bit counts serialize as decimal strings for JavaScript safety.

The crate does not prescribe DuckDB, ClickHouse, SQLite, PostgreSQL, or HTTP. A store implementation owns materialization and must apply the facet limit before returning data.

```bash
cargo fmt --check
cargo test --all-targets
cargo bench --bench snapshot_validation
```
