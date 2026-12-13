# Postmortem techniques

A technique is an independently versioned forensic parser or analyzer. Techniques never open Postmortem databases directly; they receive staged read-only inputs and emit normalized records through the protocol in [`docs/PLUGIN_PROTOCOL.md`](../docs/PLUGIN_PROTOCOL.md).

## Layout

Each distributable technique should contain:

```text
techniques/<technique-id>/
  technique.json       # versioned manifest
  README.md            # evidence sources, outputs, limitations
  fixtures/            # redistributable minimal test fixtures or fetch manifest
  expected/            # normalized expected output manifests
  src/                 # implementation
  tests/               # malformed/version/timestamp/resource tests
```

## Development contract

1. Give the technique a reverse-DNS ID and semantic version.
2. Declare exact input selectors and normalized output types in `technique.json`.
3. Keep stdout reserved for protocol frames; send bounded diagnostics to stderr.
4. Do not use the network unless the manifest and user-selected ingest profile explicitly allow it.
5. Copy or stage mutable SQLite evidence with its WAL/SHM companions before opening it.
6. Emit source row/key/offset provenance, raw timestamps, normalized timestamps, parser version, and partial-parse warnings.
7. Treat every input as hostile. Apply memory, output, recursion, and runtime limits.
8. Add fixtures from multiple schema/application versions and compare important output with an independent tool.

The Rust coordinator is the only database writer. Low-volume techniques may begin with JSONL artifacts; high-volume techniques should negotiate Arrow IPC batches without changing their logical artifact schema.

See [`manifest.schema.json`](manifest.schema.json) and [`example/technique.json`](example/technique.json) for the machine-checkable manifest shape. The example is documentation only and is not enabled by default.
