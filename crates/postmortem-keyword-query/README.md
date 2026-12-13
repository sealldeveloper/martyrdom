# postmortem-keyword-query

Validated planning boundary for Autopsy-style Ad Hoc Keyword Search.

The crate translates a bounded examiner query into candidate `postmortem-search` Tantivy requests plus an explicit authoritative verification/filter plan. It does **not** execute searches or silently claim semantics that the current index cannot provide.

Key behavior:

- phrase queries use native Tantivy phrase candidates;
- exact literal and substring queries use candidates then require verification against the authoritative field text, never the stored snippet preview;
- case-sensitive and whole-word options always require authoritative verification because the default index is case-folded/tokenized;
- safe regex uses Tantivy term-regex semantics and is parsed and length-bounded;
- source and file/result scope constraints map directly to the existing search core;
- type and date filters remain an explicit snapshot intersection for the API adapter;
- keyword lists are deduplicated and capped at 256 entries and 32 KiB total text;
- generated plans carry a deterministic fingerprint for cursor/saved-search binding.

```bash
cargo fmt --check
cargo test --all-targets
cargo bench --bench query_plan
```

See `docs/search/keyword-search.md` for the HTTP/UI integration contract.
