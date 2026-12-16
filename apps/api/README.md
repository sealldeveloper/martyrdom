# Martyrdom API

Rust/Axum case coordinator and ingest service for the Martyrdom forensic workbench.

## Storage boundary

The service deliberately does not use SQLite as the high-volume forensic database.

- `control.sqlite` (SQLite WAL): cases, sources, jobs, module state, audit/event journal and later tags/notes.
- `analytics.duckdb` (DuckDB): append-heavy file, artifact and timeline-style analytical rows.
- evidence bytes: read from immutable source adapters; never copied into either database.
- lab mode: the `AnalyticsStore` trait is the explicit seam for a ClickHouse adapter, with PostgreSQL planned for control state.

Workers submit `FileBatch`/`ArtifactBatch` values with a source-local sequence. The DuckDB adapter appends through its native bulk appender in a single transaction, writes an idempotency/watermark record, and only then publishes a compact SSE delta. Parser plugins never receive database credentials.

DuckDB is the local default because it embeds natively on Windows and Linux. The bundled feature currently compiles DuckDB from source, so the first Cargo build is intentionally slower.

## Recoverable case/source deletion

`DELETE /cases/{caseId}` and `DELETE /cases/{caseId}/data-sources/{sourceId}` accept no body, query flags, force, or cancellation option (rejected with the existing JSON `invalid_request`/422 contract). Success is **204** only after control rows, scoped analytics/receipts/current pointers, and reconstructed app-owned workspace cleanup finish. Missing/wrong-case targets and completed repeats return **404**. Active/queued durable jobs, live worker/materialization leases, unsafe paths, and unfinished cleanup return **409**. There is no implicit job cancellation.

Deletion never walks evidence paths or stored content paths. It reconstructs only `$DATA_DIR/cases/<validated-id>[/sources/<validated-id>]`, checks overlap against **all** registered canonical evidence roots (including other cases), and refuses cross-source file/derived references. Detached portable-source URIs are metadata, not paths. The configured application storage root must itself be trusted and exclusive; external bind aliases of that root are not discovered. Linux `openat2` is required: ancestors reject symlinks, descendants use descriptor-relative NOFOLLOW/NO_XDEV/BENEATH traversal, special files/mount boundaries are refused, and verified leaf symlinks may be unlinked without touching their targets. Depth is limited to128 and each walk to100,000 entries. Unsupported platforms/filesystems fail closed; `/health.capabilities.deleteCases` and `deleteDataSources` advertise availability rather than promising every tree is safe.

A durable SQLite intent precedes the separate DuckDB transaction. Failures after intent are **not rolled back across stores**: evidence reads and new admissions for that scope return409; identity/manager listings remain available; retry the same DELETE after resolving the cause. Startup replays unfinished intents before outbox/derived/run reconciliation, refusing startup if recovery cannot safely finish. No SQLite/DuckDB transactions overlap. All watermark allocators honor the persisted deletion floor, preventing cursor reuse after highest/all-row deletion.

Global mutation admission precedes scoped worker/deletion leases; final event cleanup locks dispatch then publication then SQLite. Mutation bodies are bounded before admission (2MiB, portable import64MiB,30s read deadline). An admitted handler continues to quiescence if its caller disconnects, retaining admission and GET/HEAD materialization leases through blocking work and multi-store continuation; DELETE retains both guards in its actual blocking cleanup. Materialized responses are eager bounded bytes/JSON, not lazy workspace streams. Clients must not assume a disconnected request was cancelled.

Source deletion purges scoped journal/outbox/checkpoints and emits a durable ordered `source.deleted` payload `{dataSourceId}` in the surviving case. Live/backlog delivery filters deleted identities and pending scopes. Case deletion emits ephemeral `case.deleted` `{caseId}` and closes its stream, without recreating a deleted case journal. Already delivered client events cannot be retracted: clients must clear scoped caches/epochs and ignore older queued updates after the barrier. Journal purge is cursor-chunked at1,000 rows. Tests use only disposable state and original-evidence sentinels; no real deletion is required for verification.

## Run

```bash
cargo run --release
```

Environment variables:

| Name | Default |
|---|---|
| `MARTYRDOM_DATA_DIR` | `~/.local/share/martyrdom` |
| `MARTYRDOM_BIND` | `127.0.0.1:8080` |
| `MARTYRDOM_CONTROL_DB` | `$DATA_DIR/control.sqlite` |
| `MARTYRDOM_ANALYTICS_DB` | `$DATA_DIR/analytics.duckdb` |
| `MARTYRDOM_INGEST_BATCH_ROWS` | `5000` |
| `MARTYRDOM_MAX_INGEST_JOBS` | `2` |
| `MARTYRDOM_MAX_CONTENT_BYTES` | `4194304` |
| `MARTYRDOM_TECHNIQUE_ROOT` | unset; packaged `<root>/<package>/technique.json` discovery root |
| `MARTYRDOM_TECHNIQUE_DEV_ROOT` | repository `techniques/`; set to an empty value to disable development discovery |
| `MARTYRDOM_TECHNIQUE_BIN_DIR` | unset; authoritative packaged binary directory when set |
| `MARTYRDOM_TECHNIQUE_RESOURCE_DIR` | `$DATA_DIR/technique-resources`; coordinator-owned parser resources |
| `MARTYRDOM_HASH_LOOKUP_CONFIG` | unset; optional JSON beneath the resource root (default `hash-lookup/config.json` when present) |
| `MARTYRDOM_TSK_ICAT` | `icat`; bounded TSK content extraction executable |
| `MARTYRDOM_TSK_FLS` | `fls`; bounded exact NTFS named-stream enumeration executable |
| `MARTYRDOM_MAX_TECHNIQUE_INPUTS` | `10000` per worker invocation; larger match sets are split into sequential batches |
| `MARTYRDOM_MAX_TECHNIQUE_STAGE_BYTES` | `8589934592` per worker invocation |
| `MARTYRDOM_MAX_DERIVED_FILES` | `10000` claimed derived files per worker invocation |
| `MARTYRDOM_MAX_DERIVED_BYTES` | `4294967296` claimed derived bytes per worker invocation |
| `MARTYRDOM_MAX_DERIVED_DEPTH` | `4` parent/child derivation levels (hard maximum `16`) |

The binary refuses non-loopback binding, takes exclusive locks for the workspace and both configured database paths, rejects non-loopback `Host`/`Origin` values and cross-site browser requests, and limits CORS to the Vite loopback development origins. Launcher-issued session authentication and CSRF tokens remain a packaging milestone; this daemon is not yet intended to be exposed beyond the local workstation.

## API

Both root and `/api`-prefixed routes are available during the frontend transition.

- `GET /health`
- `GET /techniques` — safely discovered packaged/development technique metadata; the trusted browser set and Recent Activity source-characterization technique are enabled by default, while every other discovered technique is opt-in
- `GET|POST /cases`
- `GET /cases/{case_id}`
- `GET|POST /cases/{case_id}/data-sources`
- `GET /cases/{case_id}/jobs` — source-catalog and child technique jobs
- `GET /cases/{case_id}/data-sources/{source_id}/technique-runs` — versioned module-run provenance and terminal state
- `GET /cases/{case_id}/files` — bounded keyset/cursor pages with source, allocation, kind, tag and browser-data filters; `data_source_id` + boundary-safe `path_prefix` + `web_category` opens evidence-only browser categories
- `GET /cases/{case_id}/data-sources/{source_id}/files/root` — lazy source-root hierarchy page, directories first; accepts `cursor`, `page`, `limit` or `page_size` (maximum 500)
- `GET /cases/{case_id}/files/{file_id}/children` — lazy child hierarchy page with case/source validation and the same cursor contract
- `GET /cases/{case_id}/files/{file_id}/content` — `Range` or `offset`/`length`, hard-capped
- `GET /cases/{case_id}/artifacts` — normalized artifact pages; `data_source_id` + boundary-safe `profile_path` scopes results to one browser profile. `analysis_reason=high_entropy` is accepted only with `artifact_type=analysis.encryption_suspected` and selects the bounded entropy-only conclusions without conflating them with confirmed encryption. `artifact_type=os.program_execution` also selects `os.prefetch_execution` rows that explicitly declare `attributes.semantic_type=os.program_execution`; the stored/source-specific type is preserved and no duplicate artifact is created. Source-summary activity facets group those rows into the single Program execution bucket.
- `GET /cases/{case_id}/accounts` — case-wide or `data_source_id`-scoped first-class account projection over current `os.account` evidence. Search, realm/host filters, limits, and opaque cursors return the camel-cased `martyrdom-accounts` `CursorPage<AccountSummary>` contract. EVTX account facts without a stable parser ID or SID remain event associations and are not invented as identities.
- `GET /cases/{case_id}/accounts/{account_id}` plus `/attributes` and `/associations` — exact account identity, decimal-string evidence attributes, typed registry/EVTX provenance, and bounded artifact/file associations. Child collections use the same opaque cursor contract; `kind=file|artifact` limits associations.
- `GET /cases/{case_id}/data-sources/{source_id}/summary?facet_limit=12` — one bounded `martyrdom-source-summary` snapshot assembled against one DuckDB source watermark. The response includes source identity/counts, current `os.system_info`, account and activity facets, browser results, technique runs, timeline bounds, and notable results. Windows `record_kind=windows_version` is the primary OS row and is enriched with architecture/hostname from `windows_system_configuration`; the configuration evidence increments `evidenceCount` rather than appearing as a duplicate operating system. It returns a strong `ETag`; `If-None-Match` produces `304 Not Modified`. Storage geometry, hashes, volumes, and file-system topology remain empty where no materialized source adapter supplies them rather than being guessed.
- `GET /cases/{case_id}/web-artifacts/tree` — browser/profile/category catalog assembled from both normalized `web.*` rows and conservatively detected browser evidence files. Profiles expose a primary `profilePath` plus `profilePaths` for split stores such as Firefox Roaming/Local data; category counts distinguish parsed artifacts from indexed evidence and never include generic system caches outside a detected browser profile.
- `GET /cases/{case_id}/artifacts/{artifact_id}/favicon` — current `web.favicon` records only. The API stages the exact provenance-linked SQLite database read-only, selects one identified BLOB, rejects non-raster/oversized/decompression-bomb content, and returns a bounded same-origin PNG with `nosniff` and `no-store`. Artifact JSON never contains favicon BLOB/base64 bytes.
- `GET /cases/{case_id}/events` — durable journal replay plus SSE live deltas; reconnects recover lag and oversized backlogs explicitly reset to the latest replay window

The web-artifact tree response is camel-cased and stable for the frontend:

```json
{"profiles":[{"id":"web-profile-…","dataSourceId":"…","browserFamily":"firefox","browserName":"Mozilla Firefox","profileName":"default-release","profilePath":"Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/default-release","profilePaths":["Users/alice/AppData/Local/Mozilla/Firefox/Profiles/default-release","Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/default-release"],"artifactCount":42,"evidenceCount":7,"categories":[{"id":"…-history","label":"History","webCategory":"history","artifactType":"web.history","artifactCount":42,"evidenceCount":1,"view":"artifacts"}]}]}
```

Firefox Roaming/Local profile roots and Safari data/cache/cookies/preferences/session roots are treated as one logical profile, including relative `AppData/...` and `Library/...` paths without a leading slash. Direct profile-directory imports use the coordinator-owned canonical source root to identify bare evidence names such as `History` and `places.sqlite`; their query path is `.`. Boundary-safe file/artifact filters expand known split roots automatically while still requiring the matching data-source ID. `web_category` queries are file-only, so result totals match tree evidence counts, and are accepted only with a detected profile prefix or the direct-root `.` sentinel. The evidence taxonomy covers history, searches, downloads, bookmarks, cookies, logins, favicons, cache, sessions, tabs, storage, autofill, preferences, extensions and add-ons, permissions and site settings, top sites, shortcuts, media history, service workers, notifications, network state, and transport security. Parsed-capable categories remain artifact views even when their current parsed count is zero; their source database/file count is exposed separately. Categories with no implemented parser, such as Service workers and Notifications, remain explicitly evidence-only. A category is omitted unless a matching artifact or conservatively recognized evidence file exists.

Completed parser reruns are superseding, not additive, for normal result views. Artifacts are staged as non-current while a module run executes; only a successful terminal run atomically promotes its complete set and hides the previous current set for the same case, data source, and technique. Failed or cancelled reruns leave the prior successful set visible. Module-run records and superseded artifacts remain available for audit/recovery, while ordinary artifact pages, data-source artifact counters, Web Artifacts, exports, and projections use only the current set. Startup reconciliation selects the latest successful durable run per source/technique and repairs persisted source counters, making repeated analysis and crash recovery idempotent. When the dedicated Windows devices parser and Recent Activity both produce the same USBSTOR observation, normal lists, counts, and source summaries retain the richer dedicated `os.usb_device` row and collapse only the matching legacy row by source plus normalized non-empty device class and instance ID. Both rows remain durable, and the collapsed legacy row remains retrievable by exact artifact ID for provenance audit; distinct device observations are never merged.

Tree refresh performs one grouped `web.*` artifact query and one bounded evidence-candidate query—never one query per profile. Exact browser evidence basenames are served through the `(case_id, kind, name, data_source_id)` index; a second `UNION` branch scans only known directory-backed stores such as cache, extension state, storage, service workers, notifications, and Safari saved state. The scan aborts rather than returning misleading partial counts if it exceeds 250,000 candidate files. Artifact grouping and `profile_path` filtering use the parser's exact `provenance.sourcePath` when supplied, with a coordinator `inputSourcePath` retained separately; the coordinator supplies `sourcePath` only when the parser omitted one. The `AnalyticsStore::web_artifact_tree` operation remains the materialization seam for a future ClickHouse browser-evidence view.

Logical-directory ingest rejects workspace/database overlap, canonicalizes the root, revalidates every directory beneath it before enumeration, never intentionally follows symbolic links, skips special files, streams wide directory entries without collecting them all, limits concurrent ingest jobs, batches writes, and leaves already committed batches queryable if a later batch fails. Full handle-relative traversal is still required to eliminate every pathname TOCTOU race on hostile mutable source trees.

On Linux, content ranges are opened with `O_NOATIME | O_NOFOLLOW`; if the examiner lacks permission for a no-atime open, Martyrdom refuses the read rather than silently falling back. The web UI does not read original file content merely on row selection—Text and Hex tabs are explicit bounded reads. Windows deployments still require validated read-only media or a write blocker for the strongest source-metadata guarantees.

## Parser techniques

`GET /techniques` returns the stable UI contract:

```json
{
  "techniques": [{
    "id": "org.martyrdom.browser.chromium",
    "name": "Chromium browser artifacts",
    "description": "…",
    "version": "0.1.0",
    "category": "Browser",
    "enabledByDefault": true,
    "supportedSourceKinds": ["directory", "disk-image"]
  }]
}
```

`POST /cases/{case_id}/data-sources` accepts `techniqueIds`. Omitting it selects compatible trusted defaults: Chromium, Firefox, Safari, Chromium/Safari extensions, Chromium state, Recent Activity, and discovered core Windows accounts, Prefetch, shell, and download-origin packages whose directory/executable identities exactly match the bundled policy. Recent Activity performs core operating-system identification as well as supported recent-activity parsing. High-volume Windows EVTX, broad registry execution/persistence, SRUM/Timeline usage, thumbnail-cache, USN journal, device-correlation, and Windows security-configuration packages are deliberately default-off until their cost and selectors are validated, as are Browser cache, Web Storage, file typing, and hash lookup. Every unrecognized package remains opt-in (`enabledByDefault: false`). `"techniqueIds": []` deliberately performs catalog-only ingest. Unknown IDs, duplicates, and incompatible source kinds are rejected before the source is persisted. There is no arbitrary 64-technique selection ceiling: the complete compatible catalog may be selected. HTTP request-byte limits and each worker's input, memory, output, time and cancellation bounds remain unchanged. Disk-image ingest validates the resulting TSK SQLite catalog as well as the process exit status: at least one recognized filesystem and filesystem-backed record must exist, so unsupported/corrupt images cannot become misleading ready sources with only the synthetic image row. The coordinator can request raw/split raw, EWF, and AFF-family TSK adapters when they are enabled in the installed build; fixed VHD and flat VMDK inputs are forced through the raw adapter only when their container structure is raw-compatible. On Linux, narrowly supported standalone stream-optimized VMDK candidates use an isolated, durable app-owned RAW representation for cataloging and every subsequent TSK/content read, while source paths retain the selected VMDK identity. Mandatory helper/runtime/user-manager/isolation checks and strict embedded-descriptor refusal apply; unsupported sparse dialects, external descriptors/backing chains, dynamic VHD and VHDX remain rejected. See [VMDK representation workflow](../../docs/VMDK_DERIVED_WORKFLOW.md) for exact limits, recovery behavior and trust assumptions. File-mode techniques support directory and disk-image sources. Data-source-mode techniques advertise their actual source kinds (for example integrity on directories/images and Plaso/Volatility on disk-image sources), but currently terminate as `skipped/runner-unsupported` at the explicit source-adapter seam; they are never matched against or fed ordinary indexed files. Artifact-mode adapters remain non-selectable until an artifact dependency/query runner exists. The selected IDs are returned on the source and atomically stored with one child job and one `module_runs` row per selected manifest/version.

`org.martyrdom.browser.extensions` emits Chromium and Safari extension metadata; Firefox extension metadata remains part of the Firefox worker. `org.martyrdom.browser.state` emits Chromium permissions, site settings, network state, and transport-security state only. `org.martyrdom.browser.cache` emits HTTP cache metadata without cached bodies, while `org.martyrdom.browser.storage` emits supported local-storage records.

After directory cataloging, the coordinator matches manifest selectors against indexed regular files, combining relative file paths with the canonical directory source root so path-aware selectors still work for direct profile-root imports. It enforces bounded input counts and staging bytes, copies matching files plus adjacent `-wal`, `-shm`, and `-journal` companions into a read-only case staging directory, and starts the exact selected JSONL worker version. Every selected registry-hive input named `SOFTWARE`, `SYSTEM`, `SAM`, `SECURITY`, `DEFAULT`, `NTUSER.DAT`, `UsrClass.dat`, or `Amcache.hve` receives allocated same-directory `.LOG1` and `.LOG2` transaction logs resolved case-insensitively within the same byte budget for both directory and TSK-backed disk-image sources. Evidence-relative transaction-log paths are retained on each normalized artifact as `provenance.registryTransactionLogSourcePaths`, so replay influence remains auditable. Normalized `os.system_info` rows use the detected operating-system name as their title and a composed version/build/architecture summary as their value. Windows EVTX semantic rows receive provider/event/action/account/process/service/device-aware display fields instead of raw type-name fallbacks. Worker stdout is frame/output bounded, stderr is bounded, execution is timed out, artifact types are checked against manifest outputs, and normalized `ArtifactRecord` batches retain module-run, input, source-file, parser ID, parser version, and worker provenance. Browser artifacts preserve the canonical `attributes.timestamps.<semantic>` object from [`../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md`](../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md); exact `raw` and legacy `raw_*` integer values are returned as decimal strings, including values above JavaScript's safe-integer limit. Technique failure is isolated from the already committed source catalog.

Firefox saved-login inputs receive same-profile NSS material in the same controlled per-input directory: `logins.json` or `signons.sqlite` plus a preferred `key4.db` (and its WAL/SHM when present), otherwise `key3.db`. `POST .../analysis-runs` accepts `firefoxDecryptLogins` and an optional `firefoxPrimaryPassword`. The password is deserialized into zeroizing memory, is never placed in argv, URLs, logs, jobs, events, or control/analytics storage, and is serialized only into the selected worker's JSONL `start.config`; it is released when that technique reaches a terminal state.

Firefox cache inputs use grouped staging rather than independent files. Cache2 stages `cache2/index` plus allocated regular `cache2/entries/<40-hex>` members and supplies an exact member/path/size manifest. Legacy Cache v1 stages `_CACHE_MAP_`, all three required `_CACHE_001_`–`_CACHE_003_` block files, and bounded allocated nested data/metadata members while excluding deleted entries, slack, trash, and unrelated files. Directory and TSK-backed image sources preserve controlled relative layouts and exact original source paths; cached response bodies and sensitive headers are not exposed by default.

File selectors are bounded literal conjunctions, never regular expressions. A selector must include at least one of `basename`, `basenamePrefix`, `extension`, `mimeType`, `pathContains`, or `pathSuffix`; `maximumBytes` only adds a size ceiling and is not sufficient by itself. Evidence paths normalize `\\` to `/`, collapse repeated separators, and receive a leading `/`; selector path literals normalize separators before matching. `caseSensitive` defaults to `true`; bundled browser manifests explicitly use `false` because their parser dispatch is ASCII-case-insensitive. Multiple fields in one selector are ANDed, while selectors in the array are ORed. Path guards should include separators (for example `/Sessions/`) so generic prefixes such as Chromium `Session_` and `Tabs_` cannot select unrelated files. Name/MIME literals are limited to 255 bytes and path literals to 2,048 bytes, with control characters rejected by both schema and runtime validation.

Manifest discovery and executable resolution are deterministic and fail closed. Each configured root is canonicalized; only immediate regular package directories and regular non-symlink `technique.json` files are read. Duplicate IDs, unknown manifest fields, traversal-bearing executables, network-enabled manifests, invalid selectors/outputs, and unsafe resource paths fail startup or selection. An explicit `MARTYRDOM_TECHNIQUE_BIN_DIR` is authoritative; otherwise the coordinator checks for a packaged binary beside the manifest, the package's `target/debug` and `target/release` binary, then `PATH`. Source-tree development prefers the freshly rebuilt debug worker; packaged desktop releases use the authoritative shared binary directory or a binary beside the manifest. A missing binary produces a terminal `skipped` job/module run with phase `runner-unavailable`; no parser result is claimed. A selector with no matches produces `skipped/no-matching-inputs`.

Universal file techniques are not truncated at `MARTYRDOM_MAX_TECHNIQUE_INPUTS`. Matches are partitioned by both input count and staging bytes into sequential worker invocations with distinct `workerRunId` provenance while retaining one examiner-visible module run. Progress and artifact commits are checkpointed after each bounded invocation. File Type Identification is ordered before dependent modules; trusted `file.type` results with confidence scores of at least 80 are projected as the effective MIME for subsequent selection and file views. The acquisition/catalog MIME remains stored separately in the `files` table and is never overwritten.

Hash Lookup accepts no plugin-selected arbitrary resource path. The coordinator loads its optional configuration only from `MARTYRDOM_TECHNIQUE_RESOURCE_DIR`, rejects symlinks and escapes, canonicalizes each `hashSets[].path`, and passes that bounded configuration in the start frame.

Embedded Extraction receives a fresh coordinator-owned `outputDirectory`. Each `derived_file` claim is containment-, symlink-, size-, hash-, count-, byte-, depth-, and ancestry-validated before a durable journal and transactional child/relationship import. Derived children are visible through normal file/content APIs and are queued for compatible selected downstream techniques; recursive archive processing is bounded by depth and ancestor hashes. Partial and unclaimed worker output is deleted. See [`../../docs/DERIVED_FILE_INGEST.md`](../../docs/DERIVED_FILE_INGEST.md).

Disk-image file techniques use bounded TSK-backed staging through `icat`. For the Windows USN technique, the coordinator reuses an exact allocated `$Extend/$UsnJrnl:$J` catalog row or performs one bounded `fls -u -l` enumeration of the allocated NTFS `$Extend` directory and records the verified metadata/attribute locator in the derived catalog. It never substitutes `$LogFile`, `$Max`, a deleted row, or whole-image bytes; see [`../../docs/WINDOWS_USN_INTEGRATION.md`](../../docs/WINDOWS_USN_INTEGRATION.md). PhotoRec is different: it requires verified contiguous unallocated byte ranges with evidence offsets. The current `tsk_loaddb` catalog boundary cannot supply that stream, so PhotoRec ends as `skipped/allocation-range-unavailable` and is never pointed at the whole image or deleted-file rows.

`plugins.rs` also retains the in-process `Technique` interface. Untrusted Python/Rust/C++/Java parsers use the versioned JSONL worker protocol described in the repository documentation. Neither path receives database credentials; only the Rust coordinator writes DuckDB and SQLite.

## Verify

```bash
cargo fmt --check
cargo check
cargo test
```

Tests cover SQLite control persistence/tail replay, DuckDB batched append and cursor paging, exclusive workspace ownership, local-request filtering, range-overflow handling, and an HTTP directory-ingest/content-range round trip.
