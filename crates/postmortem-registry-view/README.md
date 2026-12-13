# postmortem-registry-view

Storage-neutral, read-only Windows Registry hive browsing contracts for Postmortem.

The crate provides:

- a case/source/file-qualified evidence-provider boundary;
- bounded REGF parsing with optional `LOG1`/`LOG2` companions;
- sanitized in-memory fixtures and binary-hive materialization;
- root/key/value paging and bounded search;
- authenticated opaque cursors;
- lossless offsets, lengths, sequence numbers, FILETIMEs, DWORDs, and QWORDs;
- exact cell/data provenance;
- conservative SAM/SECURITY and secret-path value restrictions;
- cooperative cancellation and strict input, depth, count, preview, search, and output limits.

Deleted-cell recovery is always disabled. The crate does not authorize evidence,
serve HTTP, cache sessions, or modify hives. See
[`docs/viewers/registry-backend.md`](../../docs/viewers/registry-backend.md) for
the expected API integration.
