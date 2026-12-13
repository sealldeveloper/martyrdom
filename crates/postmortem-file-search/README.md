# postmortem-file-search

Storage-neutral validation and planning for Martyrdom File Search.

The crate separates must-match (`all`), may-match (`any`), and exclusion (`none`) predicates, enforces field/operator compatibility and bounded values, parses safe regular-expression syntax without executing it, adds an object-ID sort tie-breaker, and binds opaque cursor positions to both a query fingerprint and immutable catalog watermark.

It does **not** read evidence or execute a query. A catalog adapter remains responsible for compiling regex with a linear-time engine, applying the plan, enforcing authorization and case scope, creating immutable search snapshots, and returning exact source metadata.

```bash
cargo test --manifest-path crates/postmortem-file-search/Cargo.toml
cargo bench --manifest-path crates/postmortem-file-search/Cargo.toml --bench query_plan
```
