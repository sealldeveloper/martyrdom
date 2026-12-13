# postmortem-search

Standalone rebuildable search and review-domain boundary for Postmortem.

The crate intentionally does not depend on the current API, SQLite control schema,
DuckDB, or ClickHouse. It provides:

- typed, bounded document batches;
- a Tantivy local index implementation;
- keyword, phrase, and safe token-regex planning;
- plain-text snippets with character highlight ranges;
- authenticated, generation-scoped pagination cursors;
- analytical watermarks and atomic generation switching for rebuilds;
- cancellation checks during indexing, searching, and rebuilds;
- durable review types and a transactional `ReviewStore` trait.

Run:

```bash
cargo fmt --all -- --check
cargo test --all-targets
cargo bench --bench bounded_search
```

The benchmark is a deterministic stress harness rather than a statistical
microbenchmark. It indexes 10,000 documents, executes a 200-row bounded query,
and asserts that the result page is not allowed to grow with the hit count.

See [`../../docs/SEARCH_AND_REVIEW.md`](../../docs/SEARCH_AND_REVIEW.md) for the
integration contract and current limitations.
