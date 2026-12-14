# Martyrdom architecture

## 1. Product shape

Martyrdom is a **local forensic service with a web GUI**, not a client-side-only image parser and not the historical Autopsy 2 web frontend.

A normal launch starts one backend bound to loopback, opens the user's browser, and stores cases in a user-selected workspace. A later lab mode may expose the same service over authenticated TLS, but local mode is the security and packaging baseline.

The architecture deliberately separates:

1. **Presentation** — dense, accessible browser workbench.
2. **Case coordination** — APIs, jobs, permissions, audit events, and query planning.
3. **Evidence access** — read-only source adapters and byte-range streams.
4. **Analysis** — isolated parser workers that emit normalized artifacts.
5. **Persistence/search** — append-oriented case records, indexes, tags, notes, and reports.

## 2. Why a web UI can handle forensic cases

The browser must never receive or retain the whole evidence image. It receives only bounded query results and explicit content ranges.

Performance rules:

- Evidence is referenced by an approved backend path or drive, not uploaded through a normal HTML form.
- File and artifact tables use cursor/keyset pagination, server-side sorting/filtering, column projection, and row virtualization.
- File preview uses byte ranges. Hex view requests fixed windows (for example 64 KiB) with an LRU cache.
- Trees load children on demand and cache only expanded branches.
- Ingest writes are batched in transactions; readers use SQLite WAL during the single-user phase.
- CPU-heavy or unsafe parsing occurs in worker processes, never the API event loop.
- Job progress is pushed with SSE or WebSocket events; polling is only a fallback.
- Extracted text and keyword search live in a purpose-built index rather than `LIKE` scans.
- Thumbnail and preview generation are asynchronous and content-addressed.
- API responses are bounded by hard limits and include stable cursors.

## 3. Runtime components

### 3.1 Web workbench

React and TypeScript provide an Autopsy-style working layout:

- compact case/ingest toolbar;
- Case Explorer tree on the left;
- file/artifact result grid on the upper right;
- Content Viewer on the lower right;
- dedicated views for browser activity, timeline, image gallery, communications, keyword search, tags, and reports.

The UI is desktop-density first, but remains operable at constrained widths. Mobile is useful for review, not expected to replace a workstation for full examination.

### 3.2 Rust local API and coordinator

The coordinator is a Rust/Tokio service using Axum for the local HTTP and SSE interfaces. It owns case locks, bounded queues, job scheduling, storage connections, query planning, evidence-range streaming, worker supervision and live-event publication.

- Native TSK workers perform image/filesystem work outside the API process.
- CPU-intensive and unsafe parsers run in isolated processes.
- Python tools such as Hindsight or Plaso integrate through the same versioned plugin protocol as Rust/C++ modules.
- Workers emit validated batches; only the coordinator writes authoritative stores.
- Rust provides predictable memory use, low-overhead streaming and one cross-platform core without making the UI harder to extend.

### 3.3 Evidence source adapters

All sources implement the same conceptual interface:

```text
probe(source) -> capabilities and detected format
open(source, read_only=true) -> evidence handle
enumerate(handle, cursor) -> objects
read(handle, object_id, offset, length) -> bytes
metadata(handle, object_id) -> typed metadata
close(handle)
```

Planned adapters:

| Adapter | Initial engine | Notes |
|---|---|---|
| Logical directory | OS read-only file APIs | No symlink traversal by default; records stable metadata and access errors. |
| Raw/split/E01/AFF/VHD/VMDK | The Sleuth Kit, with image-format libraries enabled | Validate the exact packaged build and supported formats at startup. |
| VHDX/APFS/BitLocker gaps | Dedicated libraries/tools where TSK lacks coverage | Exposed behind the same adapter and capability report. |
| Logical/physical drive | TSK/device APIs via a narrowly privileged helper | Explicit confirmation, read-only open, platform-specific permission guidance. |
| Triage collection | Manifest-aware logical adapter | KAPE, Velociraptor, UAC and similar collections. |

Source objects are immutable once added. Relocation updates the source locator through an audited operation; it does not silently replace evidence.

### 3.4 Ingest engine

An ingest job is a directed pipeline rather than an unstructured callback list:

```text
source discovery
  -> volume/filesystem enumeration
  -> file metadata batching
  -> cheap classifiers (path, size, signature)
  -> fan-out to selected modules
  -> artifact normalization
  -> text/search indexing
  -> correlations and summaries
```

Module classes:

- **data-source modules** inspect a source as a whole;
- **file modules** consume matching files;
- **artifact modules** enrich or correlate previously emitted artifacts;
- **report modules** render selected case data.

Every module declares:

- semantic name and version;
- input selectors and dependencies;
- output artifact types;
- resource class (I/O, CPU, memory, external tool);
- deterministic configuration hash;
- checkpoint/cancellation support;
- license and provenance.

The scheduler uses bounded queues and per-resource concurrency. A failed parser produces an error record and does not crash the case service.

## 4. Case data model

Postmortem follows the useful concepts in The Sleuth Kit schema without initially copying it byte-for-byte.

### 4.1 Object hierarchy

Every item has a stable object ID and optional parent:

```text
case
  host/person
    data source
      image
        volume system
          volume
            filesystem
              directory/file
                derived file
                  artifact
```

Logical directories enter at the data-source/directory level. Carved and derived files preserve their derivation relationship.

### 4.2 Core records

- `cases` — identity, examiner, created time, workspace, schema version.
- `hosts`, `persons` — device and owner grouping.
- `data_sources` — source type, path/segments, timezone, acquisition metadata, hashes, status.
- `objects` — hierarchy and generic object type.
- `files` — name, parent path, allocation/deletion state, size, times, hashes, MIME/signature, filesystem metadata.
- `artifacts` — normalized typed observations or analysis results.
- `artifact_attributes` — typed name/value attributes for extensibility.
- `relationships` — associated objects, accounts, messages, downloads, and correlation edges.
- `timeline_events` — normalized temporal projection of files and artifacts.
- `ingest_jobs`, `ingest_tasks`, `module_runs`, `errors` — reproducibility and progress.
- `tags`, `notes`, `bookmarks` — examiner-created state.
- `reports`, `exports`, `audit_events` — output and chain-of-custody actions.

Artifacts are split conceptually into:

- **data artifacts** — facts found in evidence, such as a history entry;
- **analysis results** — conclusions produced by a configured technique, such as a hash-set hit or extension mismatch.

### 4.3 Browser artifact projection

Browser records share fields where possible while preserving source-specific payloads:

```text
artifact_id, case_id, data_source_id, source_file_id
artifact_type: history | download | cookie | bookmark | login | autofill |
               search_query | local_storage | session | cache | extension
browser_family, browser_name, profile, account
url, url_normalized, domain, title, value_redacted
timestamp, timestamp_kind, visit_count, transition
local_path, referrer_url, target_path
parser_name, parser_version, source_schema_version
payload_json, provenance_json
```

Credentials and cookie values are sensitive fields. The API redacts them by default and requires an explicit audited reveal/export operation in a later milestone.

## 5. Browser forensics strategy

### Chromium-family

Target Chrome, Chromium, Edge, Brave, Opera, Vivaldi, and embedded Chromium profiles. Important sources include `History`, `Cookies`, `Login Data`, `Web Data`, `Bookmarks`, `Preferences`, `Favicons`, `Top Sites`, `Network Action Predictor`, `Sessions`, cache, Local/Session Storage, IndexedDB, extension data, and sync metadata.

Schemas change frequently. Parsers must inspect table/column presence and browser version rather than assume one query. Hindsight's schema/version handling is a primary reference.

### Firefox

Target `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`, `favicons.sqlite`, `permissions.sqlite`, `content-prefs.sqlite`, `logins.json` + `key4.db`, `sessionstore*.jsonlz4`, cache2, extensions, storage, and containers.

### Safari

Target `History.db`, `Bookmarks.plist`, `Cookies.binarycookies`, downloads plists/databases, cache, LocalStorage, CloudTabs, sessions, and WebKit website data. Safari testing is corpus-driven because collection normally originates on macOS even when Postmortem is run on Windows/Linux.

### Parsing rules

- Copy live SQLite databases plus `-wal`/`-shm` companions into a case temp area before opening.
- Use read-only immutable connections when possible.
- Record the query/schema branch used.
- Preserve raw timestamps and normalized UTC timestamps.
- Report partial parsing and corruption; do not silently drop rows.
- Support SQLite free-page/WAL recovery as a separate, explicitly labelled analysis result.
- Cross-check important parsers against Hindsight, Plaso, Autopsy, and known fixtures.

## 6. Storage, search and derived content

Postmortem separates mutable control state from append-heavy forensic analytics:

- **local analytical store:** DuckDB with Arrow/RecordBatch ingestion for files, artifacts, browser events and timeline rows;
- **local control store:** SQLite WAL for cases, jobs, checkpoints, module runs, tags, notes and audit events;
- **lab analytical store:** ClickHouse;
- **lab control store:** PostgreSQL;
- **search:** Tantivy-style rebuildable sidecar, with engine choice hidden behind a stable interface;
- **text extraction:** Apache Tika worker with strict limits and sandboxing;
- **strings/raw search:** streaming byte-search worker for explicit jobs.

Native ClickHouse is not the default local store because it is not officially supported as a native Windows server, and chDB does not currently solve that packaging gap. DuckDB supplies embedded columnar execution on both target platforms. Plugins never write databases directly; the Rust coordinator validates and appends large batches, advances case watermarks and emits compact SSE deltas.

Indexes and materialized summaries are disposable derivations. Authoritative stores retain enough provenance to rebuild them. See `STORAGE_AND_PERFORMANCE.md`.

## 7. Local packaging

Target distributions:

- Windows: signed Rust launcher/daemon bundle plus browser assets and native forensic libraries.
- Linux: tar/AppImage/deb/rpm options after the binary dependency set stabilizes.
- Development: separate Axum and Vite processes.
- Optional later shell: a thin Tauri/native window may point at the same local API, but the normal system browser remains the baseline because it does not limit parser or database throughput.

Production startup should:

1. allocate a loopback port;
2. generate a one-time local session secret;
3. start the API with an explicit workspace;
4. open `http://127.0.0.1:<port>/?token=...` once;
5. exchange the URL token for an HttpOnly SameSite cookie;
6. remove the token from browser history;
7. refuse non-loopback binding unless lab mode and TLS/auth are configured.

## 8. Compatibility and validation

A parser being able to open a file is not sufficient forensic validation. Each release needs:

- versioned fixture corpora;
- expected object/artifact manifests;
- cross-tool comparison against Autopsy/TSK and specialist tools;
- malformed/corrupt input tests;
- timezone and timestamp edge cases;
- large-case performance benchmarks;
- deterministic module/version/configuration records;
- evidence-integrity tests proving no source writes.
