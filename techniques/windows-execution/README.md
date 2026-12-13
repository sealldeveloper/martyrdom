# Windows Execution and Persistence

`org.postmortem.windows.execution` is a read-only, bounded
`postmortem.plugin/v1` parser for Windows execution-supporting evidence,
persistence configuration, and application MRUs. It covers the Autopsy /
RegRipper-style sources that are not owned by the Recent Activity technique.
It never executes a referenced command, expands environment variables, opens a
network path, or contacts the network.

## Semantic outputs

The worker emits semantic artifact types rather than a generic execution or
persistence bucket. Every row also carries matching `semantic_type`, a stable
`evidence_kind`, `confidence`, and `execution_claim`.

| Output | Sources and interpretation |
|---|---|
| `os.program_execution` | BAM/DAM records with structurally valid Windows FILETIME values and `execution_semantics=observed`. |
| `os.program_presence` | RecentFileCache paths, Amcache inventory and supported modern Shimcache/AppCompatCache entries. These explicitly use `confidence=context_only`, `execution_claim=false`, and wording that they are **not proof of execution**. |
| `os.autorun_entry` | Per-user and machine Run, RunOnce, legacy RunServices, and policy Explorer Run values. |
| `os.service` | Active-control-set Services entries with `ImagePath` and/or `Parameters\ServiceDll`, start/type flags, account, dependencies, and failure command where present. Disabled services remain configuration evidence and are marked `enabled=false`. |
| `os.scheduled_task` | Task Scheduler XML registration, principals, trigger boundaries, settings, and whitelisted actions. |
| `os.application_mru` | Structurally known Office, Adobe Acrobat/Reader, Windows Media Player, 7-Zip, WinRAR, MMC, Paint/WordPad-style Applet, and Regedit histories. |

No `os.program_execution` row is produced from Amcache or Shimcache. Amcache
key last-write and Shimcache cached-file modified times are role-labelled and
are never described as execution times. Autoruns, services, and scheduled
tasks are emitted as neutral `data` configuration records; their existence is
not a maliciousness judgment.

## Registry coverage

### RecentFileCache.bcf

The read-only stream parser checks the 20-byte header (signature `FE FF EE FF`)
and reads length-prefixed, NUL-terminated UTF-16LE paths. It checks input,
record, artifact and text limits and stops with a warning at the first invalid
record. It never follows cached paths. Each `recent_file_cache` row records
`path`, zero-based `record_index`, and `field_provenance.path` (absolute
`byte_offset`, `byte_length` excluding the terminator, `encoding`). Artifact
provenance covers the entire record. There is no per-entry timestamp or claim
of current file presence or execution.

### Amcache

The parser supports:

- `Root\InventoryApplicationFile\*` (modern file inventory),
- `Root\InventoryApplication\*` (modern application inventory),
- `Root\Programs\*` (legacy `0` name, `1` version, `2` publisher), and
- legacy `Root\File\<volume>\<entry>` fields that have stable structural
  meaning (`15` path, `101` raw SHA-1 field, `100` program ID, `6` size and basic product fields).

Root-relative paths are accepted. Each identified key produces one row, not
one per alias. Modern file rows prefer nonempty `LowerCaseLongPath` over
`LongPath` and `Version` over `FileVersion`. Optional `original_file_name`,
`file_description` and `language` retain registry field provenance. Distinct
keys are not merged just because they reference the same path.

Unknown numeric fields are omitted rather than guessed. It does not infer
execution from inventory membership.

### Shimcache / AppCompatCache

The parser bounds-checks modern `10ts` / `00ts` variable-length records and
Windows 7 `BADC0FEE` x86/x64 fixed-table records in
`ControlSetNNN\Control\Session Manager\AppCompatCache`. Other schemas fail
closed with an `UNSUPPORTED_SHIMCACHE_SCHEMA` warning; the parser does not scan
arbitrary UTF-16 strings and promote them as records.

### BAM / DAM

The active control set is selected using `SYSTEM\Select\Current`. Each binary
value under BAM/DAM `UserSettings\<SID>` must contain a valid first-field
FILETIME before it is emitted. The executable path is the registry value name
and the SID is derived from the exact key path.

### Persistence and MRUs

Run-family entries are emitted per registry value. Services are joined only
between an immediate service key and its immediate `Parameters` child in the
same active control set. MRU parsing is path-specific; binary values are
accepted only for recognized MRU keys and only when they decode as bounded
UTF-16 strings. Office `[F...][T...]*path` metadata is retained in `item_raw`
and removed from the normalized `item`.

## Scheduled-task XML

Task files under `Windows/System32/Tasks` commonly have no extension. The
manifest therefore selects by path. The XML parser has no external-entity or
network resolution and only reads a whitelist of fields. Calendar schedules
(daily, weekly, monthly, and monthly day-of-week), selected days/months/weeks,
repetition interval/duration, trigger boundaries, principals, settings, and
Exec/COM action targets are preserved. It intentionally does
not copy `Password`, COM handler `Data`, ShowMessage body, or arbitrary
extension nodes. UTF-8 field provenance includes exact source byte ranges.
UTF-16LE tasks are supported, but decoded character offsets are not mislabeled
as physical byte offsets; exact XML locators and whole-file byte provenance
remain available.

## Provenance and timestamps

Registry artifacts contain the exact hive, key, value, key-cell offset,
value-cell offset, bounded value length, and (for Shimcache/BAM) in-value blob
offset. The top-level provenance points to the primary registry cell.
`attributes.field_provenance` maps normalized fields back to their source.

Canonical timestamps are stored under `attributes.timestamps` with:

- the raw 64-bit FILETIME as a decimal string (or raw XML dateTime),
- the source encoding,
- normalized UTC RFC 3339 when structurally valid, and
- exact field provenance.

A top-level artifact timestamp is supplied only from that role-labelled value.
Trigger boundaries are also indexed by role in `attributes.timestamps`.
Key last-write timestamps for Amcache, services, autoruns, and MRUs have an
explicit scope warning against interpreting them as entry creation/execution.
Raw FILETIMEs, registry/XML offsets, byte lengths, cache offsets, and other
potentially large values are decimal strings in attributes to avoid JSON
precision loss.

## Selection and transaction logs

Primary selectors are path-aware for active hives:

```text
Windows/AppCompat/Programs/RecentFileCache.bcf
Windows/AppCompat/Programs/Amcache.hve
Windows/System32/config/SYSTEM
Windows/System32/config/SOFTWARE
Users/<profile>/NTUSER.DAT
Windows/System32/Tasks/**
```

The scheduled-task selector is intentionally `pathContains`-only because task
files are extensionless and have arbitrary names. The coordinator must apply
that selector to regular file entries beneath `Windows/System32/Tasks/`; it
must not submit the directory itself. The worker independently verifies that
each staged input is a regular file, applies the manifest's 16 MiB task-file
ceiling, requires a `<Task>` XML root, and never recursively opens evidence.
This is the only coordinator seam required for task discovery.

A shallow `sourceRootOnly` fallback supports an analyst directly selecting an
exported hive. Obvious RegBack, Repair, VSS/System Volume Information, and
Windows.old paths are skipped unless `includeBackupHives=true`. SYSTEM,
SOFTWARE, and each profile's NTUSER.DAT are parsed as independent source-bound
inputs; no state is mixed between installations or profiles. `UsrClass.dat` is
not selected because this technique does not consume it (ShellBag ownership is
in the Windows Shell technique).

The coordinator should stage transaction logs as companions, not independent
inputs:

```text
Amcache.hve + Amcache.hve.LOG1 + Amcache.hve.LOG2
SYSTEM      + SYSTEM.LOG1      + SYSTEM.LOG2
SOFTWARE    + SOFTWARE.LOG1    + SOFTWARE.LOG2
NTUSER.DAT  + NTUSER.DAT.LOG1  + NTUSER.DAT.LOG2
```

At most two `.LOG1` / `.LOG2` companions are applied read-only by `notatin`.
Their bytes count against the input limit. Deleted-cell recovery is disabled.

## Bounds and cancellation

| Configuration | Default | Hard maximum / behavior |
|---|---:|---|
| `maxInputBytes` | 512 MiB | 1 GiB, including accepted transaction logs |
| `maxRecords` | 1,000,000 | 5,000,000 registry keys |
| `maxArtifacts` | 100,000 | 500,000 artifacts |
| `maxTextBytes` | 256 KiB | 1 MiB per decoded value/XML field |
| `progressInterval` | 500 | 1-100,000 artifacts |
| `includeBackupHives` | `false` | explicit opt-in |

Cancellation is checked before input parsing, for every registry key, while
processing active-system records, and before scheduled-task parsing. Input,
record, artifact, decoded text, output, process memory, and runtime are bounded.

## Fixtures and validation

Fixtures are synthetic and contain no real user data:

- `tests/fixtures/scheduled-task.xml` exercises actions, triggers, principals,
  exact UTF-8 ranges, timestamp normalization, and secret-field exclusion.
- `tests/fixtures/shimcache-10ts.bin` is a single bounded modern cache entry.
- `tests/fixtures/shimcache-win7-x64.bin` is a synthetic BADC0FEE table entry.

Validation commands:

```bash
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
../../scripts/techniques.py validate windows-execution
cargo build --release --all-targets
```

The protocol tests assert that emitted types are declared by the manifest,
source object IDs survive serialization, invalid limits fail closed, and
cancellation produces a structured error. When the prepared read-only corpus
exists at `/tmp/jimmy-registry-readonly` (or the directory named by
`POSTMORTEM_WINDOWS_REGISTRY_CORPUS`), `tests/live_corpus.rs` also verifies
service extraction and that every Shimcache presence row remains
`execution_claim=false`; it skips when the corpus is absent. A directory of
read-only task files staged from an image can be supplied through
`POSTMORTEM_WINDOWS_TASK_CORPUS` (default `/tmp/postmortem-windows-corpus`).
When `manifest.json` is present, only entries whose original path is under
`Windows/System32/Tasks` are selected, so unrelated corpus files are never fed
to this parser. `tests/live_tasks.rs` verifies no-extension UTF-16 task parsing,
command/action extraction, task paths, and calendar schedules. The current live E01 corpus
covers Microsoft Antimalware Scheduled Scan plus Windows Activation
Technologies ValidationTask files.

## Known boundaries

- Windows 7 BADC0FEE x86/x64 and modern 10ts/00ts Shimcache layouts are
  supported; other Vista/XP/vendor variants are reported as unsupported rather
  than guessed.
- Amcache inventory fields vary by Windows release; only named modern fields
  and the small stable legacy field subset above are promoted.
- Task Scheduler registry `TaskCache` correlation and task-file SD decoding are
  outside this XML parser.
- Prefetch, Event Logs, UserAssist, shell links/Jump Lists/ShellBags, accounts,
  SRUM, ActivitiesCache, and download-origin evidence are owned by separate
  techniques.
- Registry transaction logs must be staged by the coordinator; selectors do
  not submit log files as primary inputs.
