# postmortem-geolocation

Storage-neutral domain and query primitives for Postmortem's Autopsy-parity Geolocation workspace.

The crate provides:

- WGS84 validation, including antimeridian-crossing viewports;
- normalized point, track, and route records with raw time evidence, accuracy, altitude, speed, source, parser provenance, and sensitivity;
- atomic batch indexing with immutable watermarks;
- bounded grid clustering, facets, viewport queries, stable sorting, and opaque query-bound cursors;
- bounded track/route geometry contracts;
- conflict-checked CSV, GeoJSON, and GPX export requests;
- a fail-closed schematic or same-origin local-tile policy.

The in-memory index is a correctness reference, not the production case store. Production adapters should implement the same watermark, cursor, validation, cluster, and export contracts over the case analytics database and a spatial index. The crate never fetches tiles, contacts a network service, reads evidence, invents a source timezone, or serializes evidence coordinates into a URL.

## Verification

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo test --doc
cargo bench --no-run
```

`benches/spatial_query.rs` builds 100,000 normalized points and runs 50 bounded viewport queries. It is a regression harness rather than a production database benchmark.
