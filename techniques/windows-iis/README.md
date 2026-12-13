# Windows IIS W3C request metadata

`org.postmortem.windows.iis` · package/binary `postmortem-windows-iis` 0.1.0 · Apache-2.0 · protocol `postmortem.plugin/v1`.

Independent Rust executable. Build/test with `cargo build --offline --locked` and `cargo test --offline --locked` in this directory. No API changes, ingestion, networking, config execution or authentication. No external parser executable. Cargo.lock pins dependencies.

## Scope and interpretation

One staged regular **UTF-8 IIS W3C extended log file** per input. Per-file state starts empty; each `#Fields:` directive replaces the mapping, case-insensitively. Duplicate/empty/oversized field mappings fail closed. `-` means absent. Missing columns are null/false, not inferred; rows without a mapping or with wrong column counts are counted malformed and omitted. Extra and unknown column values never become attributes. LF, CRLF, first-line UTF-8 BOM, and a final unterminated line are supported. Other encodings, NCSA/IIS native formats, multiline field values, and fractional times are unsupported.

Emits `web.server_request` with numeric response status/substatus/Win32 status, duration (IIS `time-taken` milliseconds), port, validated client/server IP, common HTTP method, sanitized path/host/account context, query parameter names, and UA product/version metadata. Strict-schema `attributes.title` and `attributes.value` are identical ASCII summaries, each capped at **512 bytes**, recognized by the API's generic artifact display: `GET 200 /admin/login.aspx`. They use **only** the validated method, 100–599 numeric status and already-sanitized path. Missing/invalid components use fixed `[method unavailable]`, `[status unavailable]` and `[path omitted]` fallbacks. Only the derived summary is truncated; full bounded sanitized contexts and source provenance remain separate. Summaries never incorporate query data, headers, accounts, hosts or UA text. `cs-host` is optional. `X-Forwarded-For` is deliberately untrusted/unsupported, not substituted for client IP. Unknown method/numeric/IP values become null, not guesses. Cookie presence is boolean only. No request bodies are read.

Raw date/time are retained **only when they have numeric W3C shapes**; invalid calendar dates remain visible as shaped raw fields with null timestamp. Valid whole-second date/time becomes `...Z` based on the W3C log UTC convention, not host timezone inference. Server clock correctness, NTP, access-log completeness and integrity are not established. No request count, status code or URL alone is called malicious, successful exploitation or compromise. No findings are emitted.

### Explicit data handling, not a secrecy guarantee

All artifacts are classified `sensitive`; IPs, account names, paths, query **names**, source filenames and versions may be identifying. Source provenance and object identity are caller-supplied evidence metadata, not a redaction boundary. This is **not arbitrary-content secret detection**. The following transformations apply to parsed request values:

* Query values, Cookie/Authorization bodies, Referer values and all unknown/custom field values/names are omitted. A header named Authorization is not allowlisted. Sensitive query names such as `password` are useful metadata and can remain. Only short ASCII identifier-like decoded names (up to 64 parameters) are returned. Ambiguous/opaque names are counted, not returned; excessive parameter count omits the whole name list.
* Paths up to 2,048 bytes retain useful case/encoding and endpoint structure. Absolute URLs, network-path references, literal URL/query/userinfo delimiters, malformed escapes, non-ASCII decoded text, double encodings and encoded delimiters are omitted. Obvious credential/token/session-key marker segments and the following segment, or long opaque-looking mixed alphanumeric segments, are replaced with `[REDACTED]`. This heuristic can over-redact ordinary paths and cannot detect every secret embedded in an innocuous short path. If redaction markers expand a sanitized path beyond 2,048 bytes, its value is omitted with reason `sanitized_path_expansion_limit`. Original evidence remains accessible via byte span, not copied into warnings.
* Bounded host and account syntax is retained only if it passes conservative sensitive-marker/opaque-token filters. It is not an assertion of DNS validity or authenticated identity. Missing/ambiguous values have explicit reasons.
* UA output contains only allowlisted familiar product names with bounded numeric versions; arbitrary comments, device strings, nonnumeric versions and unknown products are not retained. Thus `curl/8.1` and browser versions can aid timelines without copying header bodies wholesale.
* `redaction_policy`, per-field `reason`, `supported_columns`, `unknown_column_count` and `classification` describe exactly what is supported. Errors contain fixed codes, never offending log text.

### Provenance

Every artifact has source path/object ID, parser/version/schema version, 1-based line number and locator, **0-based byte offset and exact byte length including any CR/LF**, plus the active `#Fields:` directive's line and byte offset. Original bytes are not rewritten or saved as attachments. Multiple input files cannot inherit a previous file's mapping.

### Limits and safe access

Defaults equal hard ceilings; configuration can only lower them. Positive integer configuration only; unknown keys rejected.

| Config | Default / hard maximum |
|---|---:|
| `maxInputBytes` | 67,108,864 bytes per file |
| `maxRecords` | 100,000 candidate noncomment rows per file, including malformed rows |
| `maxRecordBytes` | 65,536 bytes per physical line including newline |
| `maxTextBytes` | 8,192 bytes per row field |
| `maxOutputBytes` | 268,369,920 serialized artifact bytes per file (256 MiB minus 64 KiB) |

The input size is checked before reading; the reader is also limited to `maxInputBytes + 1` bytes (one sentinel byte detects growth). Reads/lines use fixed 8-KiB buffering and capped allocation; at most 64 fields per mapping/row. Parsing streams artifacts, with no corpus-sized accumulation. Per-file output includes serialized artifact JSON; the protocol separately caps the **entire process's framed output at 256 MiB**, reserving 64 KiB of its artifact allowance for control/error messages. A process-global hard output exhaustion may terminate nonzero; callers must treat missing completion as incomplete, never successful.

On Linux, each path component is opened via `openat` with `O_NOFOLLOW`; parent `..` traversal, parent symlinks, final symlinks and nonregular files are rejected. Final open uses `O_NOATIME | O_NONBLOCK`; insufficient ownership/capability fails closed without a normal-open fallback. No reads of companion files. Other operating systems fail closed with `NO_ATIME_UNSUPPORTED`: **Windows evidence supported, native Windows execution not claimed**. Files changing concurrently are not a stable forensic snapshot; the parser does not claim hash verification or immutable evidence.

Protocol intake uses capped 64-KiB frames and an eight-command synchronous bounded queue (not an unbounded channel). A full queue **backpressures** the intake reader and ultimately the sender's stdin write; it never discards commands or cancels merely because the sender pipelines a batch. At most eight commands are queued, plus the command currently processed, the reader's bounded current frame, and bounded OS pipe buffers. Coordinator-style eager start + many inputs + finish is supported **when stdout is drained concurrently**; writing an entire large batch before reading stdout can deadlock opposing pipe buffers and is not a supported client strategy. Serial request/response clients may still await ready and each input's complete frame.

Cancellation is sticky for the session once the reader reaches a `cancel` frame, and parsing then checks the atomic flag at each buffered line chunk. **Unread-frame ordering matters:** a cancel behind a pipeline cannot jump preceding stdin frames. While the queue is full, the reader is blocked sending an earlier command and cannot yet observe later cancellation. Any number of already-pipelined frames can therefore delay observation; there is no wall-clock latency guarantee from the sender's cancel write. Once observed, queued and subsequent inputs receive cancelled/partial completion without parsing request rows; already completed inputs are not retroactively cancelled. Parsing callbacks/output can also block on a non-draining consumer. A supervising host needing immediate termination must stop its worker process rather than assume unread cancellation preempts buffered work. One start per process; finish/EOF terminates. Use a fresh process after cancel. Partial streamed artifacts can precede an error; `complete.stats.partial = true` and `partialReason` identify such failures. All input/record/per-file/global-output limits still apply to pipelined batches; bounded intake does not remove the 256-MiB **process-wide** output ceiling. This budget matches manifest `maxOutputMb: 256`, the compiled hard ceiling and the configuration schema; it is not a promise that every allowed 100,000-row file or arbitrarily large batch fits. Reduced `maxOutputBytes` still applies per file, with explicit `OUTPUT_LIMIT` plus partial completion rather than silently claiming complete extraction.

The manifest narrows dispatch to `u_ex*.log` beneath `/inetpub/logs/LogFiles/W3SVC*`, case-insensitively, maximum 64 MiB. Path selectors rely on the host's normalized source-path matching. The parser validates content independently and can parse explicitly supplied staged files with unrelated names. It does not recursively discover evidence.

## Verification

`cargo test --offline --locked` covers changing/per-file mappings, missing fields, invalid date handling, malformed rows/headers/UTF-8, exact BOM/CRLF/final-line offsets, redaction and retained context, all configurable bounds, cancellation during parsing, protocol positive/negative/cancel/oversize frames, symlink rejection and atime preservation. Linux eager-intake regressions submit **96 inputs plus finish** exactly as a pipelining coordinator does, drain stdout concurrently, and verify every input completes; a second regression places cancel after the pipeline and verifies sticky cancellation of the subsequent input. A 2,000-frame diagnostic pipeline checks backpressure does not discard/re-echo untrusted commands. These regressions enforce a **15-second failure deadline**, kill/reap the test child on timeout, and cap captured stdout to **2 MiB**. They establish bounded-intake protocol compatibility, not successful execution of the full private corpus as a single 256-MiB-output process. The display fixture/integration tests assert exact title/value strings for retained, redacted and omitted paths, reject raw authentication sentinels, preserve separate nested context/provenance, and cover 512-byte summary truncation and sanitized-path expansion bounds.

`python3 scripts/validate.py` additionally checks the manifest against `../manifest.schema.json`, the artifact schema against all fixture output, config schema validity/defaults and matching output budgets, protocol counts, exact source line/byte spans and active field headers, source/object identity, independent row/field/file-byte counts, all completions, stable file metadata and access timestamps. It records exact received **framed bytes**, artifact-frame bytes (including envelope/newline) and maximum frame bytes. Requires Python `jsonschema` (tested 4.23.0). `python3 scripts/test_validate.py` tests the validator's eager 96-input single-process accounting, deadline kill/reap cleanup and oversized-output rejection using synthetic files/children only.

For explicit counts-only live corpus verification after building:

```sh
python3 scripts/validate.py --corpus /path/to/supplied/LogFiles
```

The default corpus mode uses a separate child per file; its successful counts do **not** establish cumulative single-process budget compatibility. To model a coordinator's entire eager batch with source-relative provenance and synthetic **API-shaped ULID-length module/input/file IDs**, explicitly supply the source root and use one child:

```sh
python3 scripts/validate.py --binary target/release/postmortem-windows-iis \
  --corpus /path/to/source/inetpub/logs/LogFiles \
  --source-root /path/to/source --single-process --timeout-seconds 120
```

The writer flushes start, every input and finish eagerly while the main thread drains/validates stdout concurrently. No artifact list, unbounded command queue or whole-stdout buffer is retained. The child has a configurable 1–300-second deadline (default 120), is killed/reaped on failure, and the writer is joined with bounded cleanup. Validation additionally caps frames at 64 KiB, selected files at 1,024, aggregate input at 512 MiB and directory entries at 10,000 per enumerated directory. All per-file parser limits still apply. Original file/directory access uses no-atime flags. Output is aggregates only; no raw private requests are saved. `corpus_protocol` distinguishes exact received bytes/headroom of this **standalone** modeled batch from synthetic projections, per-file sums or actual API ingestion. The mode checks every input completes without partial results before reporting success. See `../../docs/windows-iis-verification.md` for the actual tested corpus and counts; parser existence alone is not evidence of full coverage.

## Deliberate gaps

No XML/config parsing: discovered generic `web.config` files are not evidence of an IIS site/binding schema; no `applicationHost.config` sample justified a site metadata parser. No site identity inferred from staged filenames. No gzip, ETW, HTTP.sys binary logs, request-body evidence, decoded URL payload reconstruction, GeoIP, forwarded-IP trust, sessions, auth outcomes or intrusion conclusions. No registration/API restart or case ingestion is performed by this package.
