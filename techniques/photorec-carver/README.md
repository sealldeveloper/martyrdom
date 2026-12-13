# PhotoRec unallocated-space carver

`postmortem-photorec-carver` is an isolated `postmortem.plugin/v1` adapter around the documented, non-interactive PhotoRec executable. It accepts only coordinator-staged **contiguous unallocated-space ranges**, runs PhotoRec without a shell, and emits secret-safe `file.carved` artifacts plus controlled `derived_file` frames. When PhotoRec provides DFXML, every carved file carries byte-run provenance mapped back from the staged range to the original evidence offset.

The adapter is Apache-2.0. PhotoRec is **not copied, linked, or bundled** by this crate and remains GPL-2.0-or-later software supplied separately.

## Autopsy behavior researched

Autopsy 4.23's PhotoRec Carver:

- processes only objects classified as unallocated blocks;
- first stages each unallocated layout file to temporary storage, then invokes PhotoRec in scripted `/cmd` mode;
- can keep corrupt/incomplete files;
- can carve all PhotoRec families, include only specified case-sensitive families, or exclude specified families;
- checks for roughly 1.2 times the staged input size in free temporary space;
- parses PhotoRec's `report.xml` into carved layout files, preserving source byte ranges;
- adds carved files below `$CarvedFiles` and sends them through the ingest chain;
- supports a user-home `photorec.sig`, except with include-only filtering.

References consulted:

- <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/photorec_carver_page.html>
- <https://github.com/sleuthkit/autopsy/blob/develop/Core/src/org/sleuthkit/autopsy/modules/photoreccarver/PhotoRecCarverFileIngestModule.java>
- <https://www.cgsecurity.org/testdisk_doc/scripted_run.html>
- <https://www.cgsecurity.org/testdisk_doc/photorec.html>
- <https://github.com/cgsecurity/testdisk> (license/build/API review)

PhotoRec exposes internal C entry points, but there is no packaged, documented, stable `libphotorec` SDK. Linking those internals would also collapse the clean GPL process boundary. This implementation therefore uses the supported executable interface:

```text
photorec /d CONTROLLED_PREFIX /cmd STAGED_UNALLOCATED_RANGE COMMANDS
```

The input is already unallocated, so the adapter scans that entire staged stream like Autopsy does. It deliberately does **not** ask PhotoRec to reinterpret the range as a file system and find `freespace` again.

## Capability probing

At `start`, the worker probes, in order:

1. an absolute coordinator-supplied `backendExecutable`;
2. `photorec` / `photorec_win.exe` beside the worker (or in a `photorec` child directory);
3. `/usr/bin/photorec` or `/usr/local/bin/photorec` on Unix.

It does not search ambient `PATH`. The candidate must be a bounded regular non-symlink executable whose `/version` response identifies PhotoRec. The `ready` frame reports availability, version, executable SHA-256, source class (`configured`, `packaged`, or `system`), external license, and supported boundary features. It never exposes the local executable path.

If no native executable is present, `start` still returns `ready` with `native_available:false`; each input then receives `BACKEND_UNAVAILABLE`. This permits deterministic deployment health checks without falsely claiming that PhotoRec is bundled.

## Protocol

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"carve-2026-01","config":{"outputDirectory":"/case/controlled/photorec","fileTypeFilter":{"mode":"include","types":["jpg","png","pdf"]}}}
{"type":"input","input_id":"unalloc-1","object_id":812,"staged_path":"/case/staging/unalloc-1","companions":[],"metadata":{"source_path":"disk0/$Unalloc/Unalloc_1_0_1048576","allocation_status":"unallocated","source_offset":7340032,"source_length":1048576}}
{"type":"finish"}
```

### Required unallocated-range contract

Each `input` must satisfy all of the following:

- `staged_path` is a non-empty, regular, non-symlink file outside `outputDirectory`;
- `companions` is empty;
- `metadata.allocation_status` is exactly `unallocated` (or `is_unallocated:true`);
- `metadata.source_path` is coordinator provenance, not a host staging path;
- `metadata.source_offset` is the range's absolute byte offset in the original evidence object;
- `metadata.source_length` exactly equals the staged file length;
- the offset plus length does not overflow.

A concatenation of disjoint unallocated extents is not accepted as a single input because PhotoRec's relative `img_offset` could not be mapped honestly through one base offset. The coordinator should stage each contiguous extent/chunk separately.

### Output frames

For every recovered regular file the worker emits:

- a `file.carved` artifact with name, extension, size, SHA-256, controlled recovery-relative path, selected filtering policy, PhotoRec version/hash, source range, DFXML report location, and all mapped byte runs;
- a `derived_file` frame whose path is below the coordinator-created output root, with relationship `carved_from_unallocated`, size, SHA-256, and a simple source range when the DFXML runs form one contiguous span;
- bounded warnings when a report is missing, malformed, disagrees with the recovered size, or cannot be uniquely associated with a file;
- a final `complete` frame with counts and recovered bytes.

Host staging paths, PhotoRec's DFXML `<image_filename>`, backend log content, and environment values are never copied into artifacts. The absolute controlled output path appears only in `derived_file`, where the coordinator needs it to import the file.

## Configuration

| Field | Default | Behavior |
|---|---:|---|
| `outputDirectory` | none | Required before an input can run. Must be a pre-existing, non-symlink absolute directory. |
| `backendExecutable` | auto probe | Optional absolute PhotoRec/fake-backend path. |
| `keepCorruptedFiles` | `false` | Adds PhotoRec's `options,keep_corrupted_file` command. |
| `fileTypeFilter.mode` | `all` | `all`, `include`, or `exclude`. |
| `fileTypeFilter.types` | `[]` | Exact, case-sensitive PhotoRec 7.2 family names published by Autopsy 4.23. Include mode cannot be empty. |
| `maxInputBytes` | 16 TiB | Hard input bound; hard cap 16 TiB. |
| `maxRecoveredBytes` | 64 GiB | Total controlled backend output bound; hard cap 1 TiB. |
| `maxRecoveredFiles` | 100,000 | Recovered-file bound; hard cap 1,000,000. |
| `timeoutSeconds` | 3,600 | Per-input wall-clock timeout; hard cap 86,400. |
| `minFreeBytes` | 1 GiB | Reserve maintained before and during execution. Set to zero only in tightly controlled tests. |
| `maxReportBytes` | 64 MiB | Per-DFXML-report bound; hard cap 256 MiB. |
| `keepFailedOutput` | `false` | Retain controlled partial output for diagnostics. Default fail-closed behavior removes it. |

The preflight free-space requirement is `min(1.2 × input size, maxRecoveredBytes) + minFreeBytes`, following Autopsy's 1.2× intent while respecting an explicit recovered-output cap.

## Safety properties

- never opens evidence for writing and never changes its permissions;
- no shell, network, ambient `PATH`, inherited environment, or inherited stdin;
- isolated `HOME`, `TMPDIR`, current directory, stdout and stderr below controlled output;
- output root and backend must not be symlinks;
- per-input output uses hash-derived names and fail-closed `create_dir` semantics;
- backend output is monitored every 100 ms for timeout, cancellation, free-space reserve, byte count, file count, symlinks, and special files;
- cancellation kills and reaps the PhotoRec child and removes partial output by default;
- DFXML is parsed with bounded size/depth/text/count and no external entity resolution;
- DFXML byte runs must lie inside the staged range before they are mapped to evidence offsets;
- recovered files are hashed with streaming reads and imported only after a successful PhotoRec exit;
- warning frames are capped, and JSONL output is capped at 256 MiB.

Because an external process can write between monitoring intervals, the controlled directory can transiently exceed a configured byte/free-space threshold before it is killed. The coordinator should also enforce an OS-level filesystem quota or sandbox limit for strict hard isolation.

## Native integration gap

This package provides the production worker boundary but is intentionally not wired into `apps/api`:

1. PhotoRec is not distributed by the crate. Deployments must package a reviewed GPL-2.0-or-later PhotoRec executable or configure an absolute executable path.
2. The current Postmortem API coordinator rejects `derived_file` frames. It must first validate that each path stays under the assigned output root, import the file read-only into case storage, preserve its parent/source-byte relationship, and schedule downstream analysis. Until that exists, adding this manifest to the bundled catalog would make successful carving fail during frame ingestion.
3. The existing scheduler has no first-class allocation-status selector. The manifest conservatively targets `$Unalloc`/`Unalloc` names and `.unalloc`, but integration must additionally select only TSK objects classified as unallocated.
4. Custom `photorec.sig` is not enabled. The isolated `HOME` intentionally prevents implicit use of a researcher's home signature file. A future coordinator may stage a validated signature file into the isolated home, but must keep the Autopsy restriction that custom signatures cannot be combined with include-only filtering.
5. This boundary does not interpret whole disk images, choose partitions, discover file-system free space, or carve allocated files. That work belongs to the evidence/TSK layer, which must provide explicit contiguous unallocated ranges.

The fixture `fixtures/fake_photorec.py` implements the documented command-line shape, output directory convention, recovered file, and DFXML report. Protocol tests copy it to a private executable and validate behavior without depending on a native PhotoRec installation.

## Verification

```bash
/tmp/postmortem-rustfmt/root/usr/bin/rustfmt --check --edition 2024 src/*.rs tests/*.rs
cargo check --all-targets
cargo test --all-targets
cargo test --doc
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

`cargo clippy` is recommended where the component is installed. The current project toolchain may provide `rustfmt` separately and omit the Cargo `fmt`/`clippy` components.
