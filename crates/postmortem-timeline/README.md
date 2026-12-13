# postmortem-timeline

Storage-neutral contracts for the Autopsy-style Timeline workspace.

The crate keeps two expensive reads separate while pinning both to one opaque case watermark:

1. `query_buckets` requests server-side, zoom-dependent histogram aggregation plus bounded category/source facets.
2. `query_event_page` requests cursor-paged timestamp clusters for the selected range.

Stores must aggregate against the supplied watermark, apply range and filters in storage, use the event ID as the final stable sort tie-breaker, and cooperatively inspect the supplied `Cancellation` token. The service rejects stale watermarks, oversized buckets/pages/facets, overlapping buckets, unsorted clusters, and clusters whose event timestamps do not match their normalized instant.

Timestamps preserve the normalized UTC instant, exact raw evidence value, source timezone (or its absence), source field, precision, and whether normalization was inferred. Filesystem and artifact provenance remain distinct.

```bash
cargo fmt --check
cargo test --all-targets
cargo bench --bench query_validation
```
