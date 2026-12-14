# Storage and browser-performance architecture

## Decision

Martyrdom uses a **hybrid store**, because forensic data has two fundamentally different workloads.

### Local Windows/Linux mode

- **Rust service** owns every database connection and is the only writer process.
- **DuckDB** is the high-volume analytical store for immutable or versioned rows: files, filesystem records, hashes, artifacts, attributes, browser records, timeline events, extracted-text metadata and aggregate projections.
- **SQLite WAL** is the transactional control store for small mutable records: cases, source locators, jobs, checkpoints, module configuration/runs, tags, notes, review state, audit events and schema migrations.
- **Tantivy or another rebuildable search sidecar** is planned for full-text and regex-oriented search. Search indexes are derivations, not authoritative evidence records.
- Evidence bytes, extracted objects, thumbnails and reports stay outside the databases in content-addressed case storage.

DuckDB is selected locally because it is embedded and supports native Windows and Linux. It supports concurrent appends within one owning process and efficient Arrow batch ingestion. Native ClickHouse and chDB do not currently provide a supported native-Windows deployment suitable for the default local package.

### Lab/scale-out mode

- **ClickHouse** replaces DuckDB for analytical tables.
- **PostgreSQL** replaces SQLite for transactional control state.
- Object storage holds derived binaries and previews.
- The same Rust repository/query traits and HTTP contracts remain in use.

This is not a lowest-common-denominator abstraction. Local and lab adapters may use engine-specific SQL and optimizations behind shared domain operations.

## Why not use only ClickHouse

ClickHouse is excellent for append-heavy analytical rows, filtering and aggregation, but frequent OLTP-style updates are not its strongest model. Tags, job transitions, notes, permissions and audit workflows require immediate transactional semantics. `ReplacingMergeTree` represents changes through new row versions and background merging rather than ordinary in-place updates.

Native ClickHouse Server is not officially supported on Windows; the documented Windows routes are WSL2 or Docker. Requiring either would undermine a self-contained cross-platform local examiner tool. chDB is closer to an embedded ClickHouse engine but its documented Python packages currently support Linux/macOS, not native Windows.

Sources:

- ClickHouse supported platforms: <https://clickhouse.com/support/platforms>
- chDB installation: <https://chdb.readthedocs.io/en/stable/installation.html>
- DuckDB concurrency: <https://duckdb.org/docs/stable/connect/concurrency.html>
- DuckDB Rust/Arrow appender: <https://duckdb.org/docs/current/clients/rust/overview>
- ClickHouse asynchronous inserts: <https://clickhouse.com/blog/asynchronous-data-inserts-in-clickhouse>

## Write path

Workers do not write databases directly.

```text
parser/image workers
  → bounded Rust channel
  → validation + normalization
  → Arrow RecordBatch (target 10k–100k rows or latency deadline)
  → append to DuckDB/ClickHouse analytical tables
  → record durable batch watermark/checkpoint
  → publish compact live delta event
```

Rules:

- Never issue one SQL insert per file/artifact.
- Flush by row count, encoded bytes or a short freshness deadline.
- Every worker batch has `(module_run_id, batch_sequence)` for idempotent replay.
- Database commits advance a monotonically increasing case watermark.
- A crash-recovery journal reconciles control and analytical commits.
- Derived indexes and summaries consume committed batches only.
- Backpressure stops workers from exhausting RAM when storage is slower than parsing.

ClickHouse lab mode uses asynchronous or batched inserts with acknowledgement after flush. Incremental materialized views maintain hot summaries. DuckDB local mode appends Arrow batches through one owning process.

## Analytical table shape

High-volume rows are typed and relatively wide; arbitrary parser-specific details remain in typed extension columns or a bounded payload.

Core tables/projections:

- `files` — object hierarchy, path/name, allocation state, size, timestamps, filesystem fields, detected type and hashes.
- `file_streams` — alternate streams/forks and byte locators.
- `artifacts` — type/category, source object, normalized common fields, score and provenance.
- `artifact_attributes` — less-common typed attributes.
- `browser_events` — browser-optimized projection for history/download/cookie/bookmark/login/autofill/session/storage records.
- `timeline_events` — temporal projection of filesystem and artifact events.
- `relationships` — associated files/artifacts/accounts/messages.
- `text_documents` — extracted-text metadata and search-index references.
- `ingest_batch_stats` — per-batch/module counts, timings and errors.

Local databases are normally per case, so `case_id` need not lead every physical key. Lab tables include tenant/case IDs in partition and ordering keys.

## Query path

The browser never queries a database directly.

```text
browser request
  → typed API query
  → query planner selects control/analytics/search store
  → parameterized bounded query
  → compact column projection + stable cursor + watermark
  → compressed response
```

API requirements:

- hard maximum page and byte sizes;
- cursor/keyset pagination rather than deep `OFFSET`;
- explicit sort keys with deterministic tie-breakers;
- selected columns only;
- filters compiled from a typed AST, never raw browser SQL;
- cancellation when the browser supersedes a query;
- per-query timeout and memory limits;
- response compression for metadata, never recompression of already compressed evidence;
- an `as_of_watermark` option for consistent paging while ingest continues.

## Live-update model

The live browser stream is not a copy of every inserted row. The Rust service emits compact SSE events after a durable batch commit:

```json
{
  "id": 1842,
  "type": "ingest.batch_committed",
  "case_watermark": 992,
  "job_id": "...",
  "module": "browser.chromium",
  "deltas": {
    "files": 50000,
    "artifacts": 1821,
    "artifact_types": {"web.history": 1600, "web.download": 221},
    "tree_nodes": [{"object_id": 42, "child_delta": 318}]
  }
}
```

The UI applies counters immediately and refreshes only affected visible queries. If the active result sort permits safe append, it requests rows after its cursor; otherwise it marks the view as having new results and refreshes deliberately. SSE supports reconnection through `Last-Event-ID`; an event ring/journal bridges brief disconnects.

## Browser rendering rules

- Virtualize every unbounded table, tree, timeline list and thumbnail grid.
- Keep only visible rows plus a small overscan in the DOM.
- Do not store full result sets in React state.
- Use cursor pages and a bounded client LRU cache.
- Fetch tree children only when expanded.
- Fetch hex/text/media as byte ranges or tiles.
- Perform hex formatting and other CPU-heavy presentation transforms in Web Workers.
- Use server-side timeline buckets for the current zoom.
- Incrementally update counts and job state through SSE.
- Debounce filters and cancel stale requests with `AbortController`.
- Preserve selection by stable object/artifact ID rather than row index.
- Cap retained log events and stream older logs on demand.

A native GUI would not improve image parsing or database throughput. With these constraints, the browser renders only a workstation-sized viewport while Rust and the columnar engine handle the large case.

## Performance budgets

Initial engineering targets, to be validated on a documented workstation:

| Operation | Target |
|---|---:|
| Initial shell interactive | < 1.5 s after daemon ready |
| Visible tree child query (cached/hot) | p95 < 100 ms |
| File/artifact page query (hot) | p95 < 150 ms |
| Filter change to first rows | p95 < 250 ms |
| Live job/count update after commit | < 500 ms |
| Hex range request (local source, hot) | p95 < 100 ms |
| Sustained metadata ingest | benchmark-driven; no per-row SQL, bounded memory |
| Browser DOM rows per large grid | normally < 300 |

Benchmarks must include 1M, 10M and 100M-row synthetic/corpus cases, concurrent ingest plus review, cold/hot queries, restart recovery, and HDD as well as SSD evidence access.

## Modular repository boundary

Rust traits separate storage engines from forensic concepts:

```text
ControlStore
  case/job/module/tag/note/audit transactions

AnalyticsWriter
  append_file_batch / append_artifact_batch / commit_batch

AnalyticsQuery
  children / files / artifacts / browser_events / timeline / aggregates

SearchIndex
  index_batch / search / snippets / rebuild

ObjectStore
  put_derived / open_range / thumbnail / report
```

Parser plugins emit normalized Arrow or protocol batches and know nothing about DuckDB, ClickHouse or the control schema. This keeps new parsing techniques easy to add and prevents a plugin from bypassing validation, provenance or performance controls.
