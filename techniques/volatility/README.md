# Offline Volatility inventory

`org.martyrdom.volatility` accepts a single local regular file with an absolute `staged_path`, no companions and `metadata.source_kind` set to `memory-dump` in a `martyrdom.plugin/v1` input. The coordinator selects the source kind; the manifest's octet-stream selector does not authorize other kinds. The worker never downloads Volatility, profiles or symbols.

## Start configuration

- `{}` selects Volatility 3 with the three default Windows inventories (processes, modules and network). Install symbols locally. Example: `{"volatilityVersion":3,"symbolDirectories":["/opt/local/symbols"]}`.
- `{"volatilityVersion":3,"includeVolatility2":true,"profile":"Win7SP1x64"}` runs both generations for Windows. Select v3 plugin names; at least one must have a v2 equivalent (pslist, modules or netscan). Services and hives stay v3-only. `volatilityPath`, `pythonPath` and `symbolDirectories` apply only to v3 in this mode; install `vol2` or `volatility2` separately. If one engine is unavailable or a plugin fails, check warnings for incomplete coverage. Global time, disk and row limits still apply to the combined run. Results are not merged: use numeric `attributes.engine_version` (2 or 3) to distinguish observations.
- `{"volatilityVersion":2,"profile":"Win7SP1x64"}` requires an appropriate local Windows profile. Volatility 2 has no offline flag, so this backend requires Linux with seccomp support.
- Automatic discovery searches next to the worker (`volatility/vol` or `volatility2/vol2`, corresponding `resources/` subdirectories and the worker directory), then absolute PATH entries. Volatility 2 looks for `vol2` or `volatility2`. A trusted operator can instead set an absolute `volatilityPath`, and optionally an absolute `pythonPath` to interpret that script. Only use trusted tools, Python environments, search paths and symbols. The desktop release workflow bundles the offline Volatility 3 inventory engine and Python runtime beside this worker. For local Linux x86_64 development, run `python3 apps/desktop/scripts/bundle_volatility.py linux x86_64 techniques/volatility/target/release` from the repository root after building the release worker. Volatility 2 remains external.
- `backend` defaults to `auto`, reporting missing dependencies in `ready.capability`. `external` fails startup instead. `fake` requires `allowTestBackend:true` and reads only the synthetic JSONL fixture format for v3 tests.
- Optional `plugins` is a nonempty array of unique exact strings from the selected version's column, for a single OS. For example: `{"plugins":["linux.pslist.PsList","linux.lsmod.Lsmod"]}`. No arbitrary arguments, Python module entry points, custom plugin directories or unknown configuration keys are accepted.

| Output | Volatility 3 | Volatility 2 |
| --- | --- | --- |
| `memory.process` | `windows.pslist.PsList` | `pslist` |
| `memory.module` | `windows.modules.Modules` | `modules` |
| `memory.network` | `windows.netscan.NetScan` | `netscan` |
| `memory.service` | `windows.svcscan.SvcScan` | — |
| `memory.hive` | `windows.registry.hivelist.HiveList` | — |
| `memory.process` | `linux.pslist.PsList`, `mac.pslist.PsList` | — |
| `memory.module` | `linux.lsmod.Lsmod`, `mac.lsmod.Lsmod` | — |

Service records include only name, display name, PID, start type, state and service type. Hive records include path and offset, not contents. Module offsets and code sizes are distinct from load addresses and full sizes. A Volatility 3 symbol requirement failure emits `VOLATILITY_SYMBOLS_UNAVAILABLE`; check the image format and OS before installing matching symbols locally. An unavailable translation layer can also prevent symbol resolution. The remaining selected inventories still run.

Only projected scalar inventory fields are published. No command lines, raw field maps, nested objects, diagnostic output or extracted files are returned. Artifacts are private and include plugin, renderer, record number and a hash of projected metadata. A failed inventory emits a warning without forwarding external stderr.

Volatility 3 runs with `--offline` and a temporary cache. On Linux a child process filter also blocks native socket creation for both generations, including help probes. This is not a sandbox for untrusted executables. The worker clears inherited tool configuration and uses a disposable home and work directory. Keep `tempDirectory` on trusted local storage. The v3 JSONL parser bounds each line (`maxRowBytes`, default 4 MiB); v2 `columns`/`rows` JSON is capped at 16 MiB per invocation. Other limits include `timeoutSeconds`, `probeTimeoutSeconds`, `maxInputBytes`, `maxPluginOutputBytes`, `maxDiskBytes` and `maxRows`.

## Local verification

```sh
cargo build --offline --locked
cargo test --offline --locked
```

Protocol tests exercise disposable executable stand-ins, not real memory images.
