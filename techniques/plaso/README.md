# Plaso timeline adapter

`org.postmortem.plaso` is a read-only `postmortem.plugin/v1` adapter for an
**external** Plaso installation. It runs `log2timeline` against one staged disk
image, exports the resulting storage file with `psort -o json_line`, and streams
normalized `timeline.event` records to the coordinator. Neither Plaso nor its
Python dependencies are bundled by this crate.

## Autopsy 4.23 parity

Autopsy's Plaso data-source ingest module:

- accepts disk-image data sources rather than logical-file sources;
- processes all partitions and VSS stores;
- uses the image time zone, two Plaso workers, and no content hashing;
- disables `chrome_cache` because Recent Activity already covers it;
- disables the slow `winreg` and `pe` parsers unless explicitly enabled;
- converts Plaso storage through `psort` and publishes events to Timeline, not
  the ordinary Results tree; and
- excludes duplicate/low-value `FILE`, `WEBHIST`, `UNKNOWN`, and `PE Import
  Time` events during import.

This adapter preserves those defaults while allowing bounded configuration.
The behavior was checked against:

- <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/plaso_page.html>
- <https://www.sleuthkit.org/autopsy/docs/api-docs/4.23.0/_plaso_ingest_module_8java_source.html>
- <https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html>
- <https://plaso.readthedocs.io/en/latest/sources/user/Collection-Filters.html>

## Dependency discovery and capability probing

At `start`, the worker resolves both `log2timeline` and `psort` in this order:

1. explicit `log2timelinePath` / `psortPath` configuration;
2. `plaso/`, `resources/plaso/`, or the directory beside the worker binary;
3. executable names on `PATH` (`log2timeline.py`, `log2timeline`, and platform
   equivalents; likewise for `psort`).

It then runs bounded `--version` and `--help` probes. The `ready` frame reports
`capability.available`, executable paths, and the observed Plaso version. In
`auto` mode a missing installation produces `ready` with `available: false`;
input then fails with `DEPENDENCY_UNAVAILABLE`. In `external` mode the start
itself fails closed. This package never claims Plaso is present merely because
the adapter exists.

The probe detects current and historical option spellings (`--vss-stores` /
`--vss_stores`, `--file-filter` / `--filter-file`, `--timezone` / `-z`) and
rejects tools that do not expose the required controls.

## Configuration

All fields are optional unless described otherwise:

```json
{
  "backend": "auto",
  "log2timelinePath": "/opt/plaso/bin/log2timeline.py",
  "psortPath": "/opt/plaso/bin/psort.py",
  "timezone": "Australia/Sydney",
  "outputTimezone": "UTC",
  "parserExpression": "winevtx,winreg",
  "enableSlowParsers": ["winreg"],
  "fileFilterYaml": "type: include\npaths:\n- '/Windows/System32/winevt/Logs/.+'\n",
  "workers": 2,
  "timeoutSeconds": 14400,
  "maxInputBytes": 17592186044416,
  "maxDiskBytes": 68719476736,
  "maxExportBytes": 8589934592,
  "maxEvents": 10000000,
  "maxEventBytes": 1048576,
  "tempDirectory": "/coordinator-controlled/plugin-temp"
}
```

`parserExpression` is passed as one argument without a shell. `chrome_cache` is
always excluded unless the expression already makes an explicit choice; `pe`
and `winreg` remain excluded until named in `enableSlowParsers`. Collection
filter YAML is written inside the per-run temporary directory and passed via
the tool version's advertised file-filter flag. The YAML is limited to 64 KiB.

The coordinator should provide a writable, sandboxed `tempDirectory`. The
worker creates a randomly named child and deletes it when the input completes.
It never writes to the evidence path.

## Output

Each `timeline.event` has:

- normalized UTC RFC 3339 timestamp when Plaso supplied a supported timestamp;
- the original timestamp value;
- parser, plugin, data type, source labels, timestamp description, bounded
  message fields, host/user/file identifiers, and Plaso version;
- canonical evidence `source_path`, event line, source object ID, and the
  Plaso pathspec location/type when present; and
- `sensitivity: "private"`, because timeline messages and identities can
  contain personal information.

Malformed JSON lines become bounded warnings. Unknown timestamp encodings are
retained as raw values with `UNNORMALIZED_TIMESTAMP`; they are not guessed.

## Safety and limits

- no network access and no shell invocation;
- staged input must be a regular file and is opened only by Plaso;
- command stdout/stderr are continuously drained but only 64 KiB are retained;
- Unix children run in a separate process group so cancellation and timeout
  terminate Plaso worker processes as well as the launcher;
- wall-clock, working-directory disk, export-size, event-count, event-line, and
  protocol-output limits are enforced;
- generated storage/export/filter files stay in the private temporary child;
- symlinks are not followed while measuring working disk use; and
- cancellation is checked during external execution and event streaming.

## Deterministic test backend

`backend: "fake"` copies the staged JSONL fixture directly to the normalizer.
It is rejected unless `allowTestBackend: true` is also present. Its artifacts
are marked `backend: "fake"` and `test_only: true`. It is for tests only and is
never selected as a fallback when Plaso is absent.

## Honest limitations

- The adapter does not install, update, or download Plaso.
- Plaso output schemas vary; only stable, explainable JSON-line fields are
  normalized. Unrecognized fields remain outside the artifact rather than
  being inserted as arbitrary JSON.
- Split-image staging must preserve the naming/location relationship expected
  by the installed Plaso/dfVFS release. Companion paths are carried by the
  protocol but are not rewritten by this adapter.
- Password-protected/encrypted sources are not decrypted.
- This first release uses JSONL artifact frames. Very large cases should later
  negotiate Arrow batches without changing the logical `timeline.event` type.
