# Volatility 3 memory analysis adapter

`org.postmortem.volatility` is an isolated `postmortem.plugin/v1` adapter for an
**external Volatility 3 installation**. It analyzes a coordinator-staged memory
image with an explicitly selected set of non-dumping plugins and streams typed
process, network, module, handle, registry, and timeline artifacts. This crate
does not contain Volatility, its Python dependencies, or symbol packs.

## Autopsy 4.23 parity and deliberate differences

Autopsy's experimental Volatility Data Source Processor adds a **Memory Image
File** data source, lets the examiner choose a Volatility profile and plugins,
saves each plugin's module output, and—when an associated disk image was
previously ingested—attempts to create Interesting Item links to matching disk
files. Ordinary ingest modules are not run on that memory-image source.

This adapter preserves the important boundary: a memory image is analyzed as a
data source, plugin selection is explicit, each plugin is independently
identified in provenance, and a failed plugin does not erase successful plugin
results. It targets current Volatility 3 rather than emulating Autopsy's older
profile-oriented interface. Volatility 3 normally uses automagic plus symbol
tables; local symbol directories replace the old profile selector.

Postmortem does not yet create Autopsy-style disk-file Interesting Item links.
The normalized path/process/module fields and source object IDs are the stable
inputs for a later correlation step. Raw per-plugin JSONL is temporary worker
output and is deleted when the input completes; durable preservation of raw
module output is also a coordinator integration gap.

Primary references:

- <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/volatility_dsp_page.html>
- <https://volatility3.readthedocs.io/en/v2.28.0/vol-cli.html>
- <https://volatility3.readthedocs.io/en/stable/basics.html>
- <https://github.com/volatilityfoundation/volatility3>
- <https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/cli/text_renderer.py>

The adapter is Apache-2.0. An installed Volatility distribution is governed by
the Volatility Software License and is not redistributed here.

## Dependency discovery and honest capability reporting

At `start`, the worker validates configuration and probes one external CLI:

1. `pythonPath` plus a fixed bootstrap that imports `volatilityModule` and calls
   its `main()` entry point, when both are explicitly configured;
2. `pythonPath volatilityPath`, for an explicitly configured `vol.py` script;
3. an explicitly configured executable `volatilityPath`;
4. `vol`, `vol.py`, `volatility3`, `volatility`, or `vol.exe` under
   `volatility/`, `resources/volatility/`, or beside the worker; then
5. the same executable names on `PATH`.

The bounded `-h` probe captures the Volatility banner/version and verifies
support for `--offline`, a private `--cache-path`, file input, JSONL rendering,
local symbols when requested, and every selected plugin. In `auto` mode a
missing dependency produces `ready` with `capability.available: false`; input
then fails with `DEPENDENCY_UNAVAILABLE`. In `external` mode the start fails.
The adapter never reports Volatility as available merely because this worker is
installed.

A Python module invocation is explicit because Python environments differ and
not every package exposes the same module entry point. The current PyPI package
normally installs the `vol` executable.

## Configuration

At least one plugin is mandatory:

```json
{
  "backend": "external",
  "volatilityPath": "/opt/volatility/bin/vol",
  "plugins": [
    "windows.pstree.PsTree",
    "windows.netscan.NetScan",
    {"name": "windows.registry.printkey.PrintKey", "arguments": ["--key", "Software\\Microsoft"]},
    "timeliner.Timeliner"
  ],
  "symbolDirectories": ["/opt/volatility-symbols"],
  "timeoutSeconds": 21600,
  "probeTimeoutSeconds": 15,
  "maxInputBytes": 8796093022208,
  "maxDiskBytes": 17179869184,
  "maxPluginOutputBytes": 2147483648,
  "maxRows": 5000000,
  "maxRowBytes": 4194304,
  "maxTreeDepth": 256,
  "tempDirectory": "/coordinator-controlled/plugin-temp"
}
```

Supported plugin families are intentionally restricted:

- process: `pslist`, `pstree`, and `psscan` implementations;
- network: `netscan`, `netstat`, and `sockstat` implementations;
- modules: `dlllist`, `modules`, `modscan`, and `lsmod` implementations;
- handles/open files: `handles` and `lsof` implementations;
- registry: the exact Windows `hivelist`, `hivescan`, `printkey`, and
  `userassist` plugins; and
- timeline: `timeliner.Timeliner`.

Dumping, credential-dump, arbitrary custom-plugin, and executable-content
plugins are not in this allowlist. Plugin arguments are passed as literal argv
without a shell, but worker-controlled global options, dumping options, custom
plugin/symbol paths, renderer, input, cache, output, config, and network-mode
overrides are rejected.

## Offline symbols and configuration isolation

Every real invocation includes:

```text
-q -r jsonl -f <staged-memory> --cache-path <private-cache> --offline
-o <private-generated-output> [--parallelism off] [-s <local-symbol-dirs>]
<explicit-plugin> <validated-plugin-arguments>
```

`--offline` disables online JSON/ISF discovery, Windows symbol downloads, and
Linux/macOS banner-repository searches. No symbol pack is downloaded or
installed by this worker. Symbol directory paths must already exist and are
canonicalized before use. Volatility's `HOME`, `USERPROFILE`,
`XDG_CONFIG_HOME`, `APPDATA`, and `LOCALAPPDATA` point inside the private work
directory, preventing ambient user configuration from adding plugin paths or
changing online behavior. Proxy and Python injection environment variables are
removed.

Volatility may build its symbol cache inside the bounded private cache. Large
symbol packs can make the first run slow; examiners should provision and verify
them separately. The worker records the canonical symbol directories used, but
the coordinator still needs a release-time symbol-pack hashing/inventory UI.

## Normalized output

| Artifact type | Typical source plugins | Canonical fields |
|---|---|---|
| `memory.process` | pslist, pstree, psscan | PID/PPID, name, offsets, counts, session, create/exit time, path, command line |
| `memory.network` | netscan, netstat, sockstat | protocol, local/remote endpoint, state, PID/process, created time, offset |
| `memory.module` | dlllist, modules, modscan, lsmod | PID/process, base, size, module name/path, offset |
| `memory.handle` | handles, lsof | PID/process, handle, type, access, name/path, offset |
| `memory.registry` | hivelist, hivescan, printkey, userassist | hive, key/value/type/data, last-write time, volatile flag |
| `timeline.event` | timeliner | source plugin, description/path, one event for each present created/modified/accessed/changed timestamp |

Every artifact includes:

- the exact selected Volatility plugin and literal plugin arguments;
- canonical evidence source path and source object ID;
- JSONL output line, nested tree depth/path, renderer, and SHA-256 of the
  plugin row after removing `__children`;
- canonical symbol directories and observed Volatility version;
- curated category fields plus a bounded `volatility_fields` copy of all row
  columns; and
- `sensitivity: "private"`.

Volatility JSON/JSONL represents tree plugins with nested `__children` arrays.
The worker iteratively flattens them, preserves their tree position, and caps
depth and total rows. Volatility datetime values are normalized to UTC RFC 3339
when parseable; raw values are retained.

## Safety and resource behavior

- Evidence must be a regular staged file; no evidence path is written.
- Evidence bytes are parsed, never launched as code.
- The external dependency is started without a shell and receives null stdin.
- Custom Volatility plugin directories are not supported because Volatility
  evaluates Python files found there.
- Each plugin writes stdout to a bounded private JSONL file; stderr is drained
  continuously and retained only up to 64 KiB for diagnostics.
- Unix children receive their own process group so timeout/cancellation kills
  spawned Python processes too.
- One wall-clock deadline covers all selected plugins. Input size, per-plugin
  JSONL size, work-directory disk use, row count, line size, tree depth, and
  protocol output are bounded.
- Plugin exit failures produce `VOLATILITY_PLUGIN_FAILED` warnings and later
  plugins continue. Dependency, cancellation, deadline, and hard resource
  failures stop the input honestly.
- The per-input temporary directory, private config, cache, JSONL, and any
  generated files are deleted on completion.
- The manifest declares `network: false`; the coordinator should still enforce
  OS-level network denial as defense in depth.

## Deterministic test backend

`backend: "fake"` reads the staged fixture envelope format:

```json
{"plugin":"windows.pslist.PsList","row":{"PID":4,"ImageFileName":"System","__children":[]}}
```

It is rejected unless `allowTestBackend: true` is also present, never selected
as an automatic fallback, and marks every artifact `test_only: true`. It tests
normalization and protocol behavior without installing Volatility or processing
a real memory sample.

## Build and verify

```bash
cargo test --all-targets
cargo build --release --all-targets

python3 - <<'PY'
import json
from jsonschema import Draft202012Validator
schema = json.load(open('../manifest.schema.json'))
manifest = json.load(open('technique.json'))
Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```

## Native and integration gaps

- Real Volatility execution needs a separately installed and licensed Volatility
  3 CLI plus compatible local symbols; CI tests use fake executables only.
- The coordinator does not yet expose Memory Image File setup, plugin selection,
  symbol inventory, or this data-source technique in the Add Source workflow.
- Current data-source staging must pass the complete memory image directly;
  split acquisitions and swap layers are not yet modeled.
- Raw module-output preservation and associated disk-image path correlation are
  pending coordinator/storage work.
- Volatility output schemas vary by OS/plugin/version. Bounded raw columns are
  retained so mappings remain explainable, but real Windows/Linux/macOS corpus
  validation is still required.
- JSONL is appropriate for the first adapter. Very large results should later
  negotiate Arrow batches without changing the logical artifact types.
