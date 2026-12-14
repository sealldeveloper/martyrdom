# TSK image/source worker boundary

Status: `crates/martyrdom-tsk-worker`, the ABI in `include/martyrdom_tsk_bridge.h`, and the in-tree `native/tsk-bridge` implementation are present. The reviewed native backend is built from the pinned private TSK/libbde prefix and currently advertises read-only raw/split-raw access plus BitLocker numerical recovery-password unlock. The API and native desktop now use this worker for capability-gated BitLocker source admission. Ordinary unencrypted disk-image admission still uses the existing `tsk_loaddb`/`tsk.sqlite` path; the worker is not yet its general replacement.

## Security and process boundary

`martyrdom-tsk-worker` is a child process. It receives newline-delimited JSON on stdin and writes only newline-delimited protocol JSON to stdout. Diagnostics belong on stderr and must be captured and bounded by the coordinator.

The worker and reviewed bridge:

- open evidence read-only and never accept an evidence output path;
- reject unsupported capabilities rather than inferring them from a compiled feature;
- preserve source-segment ordering and recheck source identity at supported open/read boundaries;
- cap enumeration pages at 10,000 objects and one worker read at 4 MiB;
- support cancellation and convert native exceptions/panics into framed failures;
- process one data operation at a time while still accepting cancellation;
- validate a BitLocker numerical recovery password before use;
- serialize the recovery-password field as `[REDACTED]` for Rust debug/bridge JSON and pass the real bytes to the bridge through the separate secret ABI;
- never place the recovery password in argv, an environment variable, a response frame, a durable source/job/plan/event, or a plaintext image; and
- expose a successfully unlocked BitLocker volume only through bounded random-access reads.

The coordinator remains responsible for sandboxing, process limits, stderr limits, executable discovery/hashing, job checkpoints, database writes, and removal of process-local leases.

## Build and test

The default Rust build does not require libtsk:

```bash
cd crates/martyrdom-tsk-worker
cargo test --locked --all-targets
cargo check --locked --all-features --all-targets
cargo build --locked --release
```

Without `native-tsk`, or when no validated bridge is available, real image open/enumerate/read and BitLocker unlock fail closed. The deterministic fixture backend exercises the hierarchy/read protocol in tests but is not a native forensic capability.

Build the pinned native backend from the repository root:

```bash
native/tsk-bridge/vendor/build.sh
cmake -S native/tsk-bridge -B build/tsk-bridge -G Ninja \
  -DMARTYRDOM_REQUIRE_NATIVE_BACKEND=ON
cmake --build build/tsk-bridge
ctest --test-dir build/tsk-bridge --output-on-failure
```

Then build the worker with the loader and point it at the bridge:

```bash
cargo build --manifest-path crates/martyrdom-tsk-worker/Cargo.toml \
  --locked --release --features native-tsk
export MARTYRDOM_TSK_BRIDGE_PATH="$PWD/build/tsk-bridge/libmartyrdom_tsk_bridge.so"
./crates/martyrdom-tsk-worker/target/release/martyrdom-tsk-worker
```

The API discovers `martyrdom-tsk-worker` beside its executable or on `PATH`; `MARTYRDOM_TSK_WORKER` overrides that executable path. The worker itself loads the bridge from `MARTYRDOM_TSK_BRIDGE_PATH`.

The Linux desktop release build compiles the worker with `native-tsk`, requires the capability-enabled vendored bridge, stages the bridge plus its pinned `libtsk.so.23` and `libbde.so.1` beside the executables, and includes the source/license inventory. Its sibling `martyrdom-tsk-worker` launcher sets `MARTYRDOM_TSK_BRIDGE_PATH` and a package-private `LD_LIBRARY_PATH` before starting the real worker executable, and packaging fails unless that staged sibling advertises the BitLocker read-only capability. Windows and macOS release packages currently omit this Unix-built native backend and therefore fail closed for BitLocker admission unless a separately reviewed compatible deployment is configured.

The pinned public BitLocker known-answer procedure is documented in [`../native/tsk-bridge/README.md`](../native/tsk-bridge/README.md). It verifies authenticated bounded reads without materializing a decrypted image.

## Protocol

Protocol identifier: `martyrdom.tsk-worker/v1`.

Every command has a unique `request_id`. Normal operations produce a typed result or `error` and a final `complete` frame; long operations may also emit progress/warning frames. Unknown commands, malformed limits and protocol mismatches fail as framed errors.

Handshake:

```json
{"type":"hello","request_id":"h1","protocol":"martyrdom.tsk-worker/v1","coordinator_version":"0.1.0"}
```

```json
{"type":"ready","request_id":"h1","protocol":"martyrdom.tsk-worker/v1","worker_version":"0.1.0"}
{"type":"complete","request_id":"h1","status":"ok"}
```

Capability probe:

```json
{"type":"capabilities","request_id":"cap1"}
```

The response identifies the backend, exact native TSK version when available, per-format probe/open/enumerate/read flags, device/deleted/unallocated support, page/read caps, read-only guarantees, and these BitLocker-specific fields:

- `supports_bitlocker_recovery_password`;
- `bitlocker_random_access_only`.

Packaging and source admission must query the final installed bundle. A Rust feature, a header, or a system library is not proof that the packaged bridge can open a format or unlock BitLocker.

### Source locator and identity

```json
{
  "type":"probe",
  "request_id":"probe1",
  "source":{
    "evidence_id":"acquisition-2026-001",
    "kind":"image_files",
    "segments":[
      {"path":"/evidence/disk.001","expected_size":2147483648,"sha256":"..."},
      {"path":"/evidence/disk.002","expected_size":2147483648,"sha256":"..."}
    ],
    "format_hint":"split_raw",
    "sector_size_hint":512,
    "metadata":{}
  }
}
```

Segments preserve coordinator ordering. Supplied sizes, hashes and evidence IDs strengthen substitution detection but remain coordinator assertions unless the backend actually verifies content. Source IDs are deterministic over acquisition identity, format, sector size and segment identities. Object IDs must represent durable native coordinates, not process pointers.

### Open, unlock, enumerate, read and close

```json
{"type":"open","request_id":"open1","source":{"kind":"image_files","segments":[{"path":"/evidence/disk.img"}],"format_hint":"raw"}}
```

`opened` returns an opaque process-local handle, rechecked identity and root objects. For the current native bridge these roots include a volume system and its volumes, or one whole-image volume when no volume system is detected.

BitLocker unlock requires an exact `volume_object_id` returned by that same open handle:

```json
{
  "type":"unlock_bitlocker",
  "request_id":"unlock1",
  "handle":"source-1",
  "volume_object_id":"volume:...",
  "recovery_password":"000000-000000-000000-000000-000000-000000-000000-000000"
}
```

The password must contain eight valid six-digit BitLocker groups. The bridge creates a pinned, bounded read-only adapter for the selected allocated volume, sets the password before libbde open/unlock, and presents decrypted reads to TSK through `tsk_img_open_external`. The result must confirm `read_only:true` and `random_access:true`.

When TSK recognizes the decrypted filesystem, the unlocked root is enumerable:

```json
{
  "type":"enumerate",
  "request_id":"enum1",
  "handle":"bitlocker-1",
  "parent_id":"file:5",
  "cursor":null,
  "limit":1000,
  "include_deleted":true,
  "include_unallocated":false
}
```

When authentication succeeds but the inner filesystem is absent, partial or unsupported, the bridge returns one `decrypted:volume` object instead. That object permits bounded raw reads but does not fabricate a filesystem catalog.

```json
{
  "type":"read",
  "request_id":"read1",
  "handle":"bitlocker-1",
  "target":{"target":"object","object_id":"file:42"},
  "offset":0,
  "length":65536
}
```

Reads return base64 bytes, returned length, EOF state and SHA-256 of the returned range. The worker rejects zero/oversized reads and the API applies its own bounded adapter on top.

```json
{"type":"close","request_id":"close1","handle":"bitlocker-1"}
```

Cancellation targets an in-flight request:

```json
{"type":"cancel","request_id":"cancel1","target_request_id":"enum1"}
```

A canceled request emits `CANCELED` and completes with canceled status. Native errors use stable codes and must not include recovery material.

## Native ABI

ABI version remains `1`. The header declares:

- `pm_tsk_bridge_abi_version()`;
- `pm_tsk_version()`;
- `pm_tsk_bridge_capabilities()`;
- `pm_tsk_execute_json()`;
- optional secret-bearing `pm_tsk_execute_json_with_secret()` for capability-gated BitLocker unlock; and
- `pm_tsk_free_buffer()`.

The non-secret bridge request uses protocol `martyrdom.tsk-worker/v1` and contains one tagged backend operation. For BitLocker, JSON contains only the redacted recovery-password representation; the actual bytes are the separate secret-buffer argument and are wiped with owned buffers.

The reviewed in-tree backend currently advertises:

- raw and split-raw probe/open/enumerate/read;
- volume-system and filesystem enumeration;
- deleted entries;
- no raw-device or unallocated-range support;
- BitLocker numerical recovery-password unlock; and
- a strict random-access-only/no-plaintext-image guarantee.

BitLocker ranges in split images currently fail closed because the reviewed bounded libbfio adapter accepts one source segment only. The bridge built without the pinned vendored backend advertises no capability and returns `NATIVE_BRIDGE_UNAVAILABLE`.

## Native desktop/API source admission

BitLocker source admission is implemented in the shared API coordinator and native desktop:

1. **Probe only:** Add Source sends a path-only probe. The API validates the disk-image path/workspace boundary, starts a fresh worker, requires the exact protocol, queries capabilities, probes/opens the source, and returns only current root-volume descriptors. No handle or secret survives this preview.
2. **Explicit selection:** The desktop requires one returned root volume and a valid masked 48-digit numerical recovery password. Changing the path/kind, clearing/canceling, or closing the dialog invalidates and zeroizes local state.
3. **Fresh admission cycle:** Create Source revalidates the image, starts a new worker, repeats capability/probe/open, requires the exact current volume object, unlocks it, and transfers that worker into an in-process lease keyed by the new source ID. The earlier probe is not trusted as authorization.
4. **Catalog:** If the unlocked root contains an enumerable filesystem, the coordinator performs bounded breadth/depth enumeration and writes ordinary file records. Source-time techniques are marked `explicit-analysis-required` rather than pretending that TSK-SQLite-only companion resolvers ran.
5. **Content reads:** Indexed BitLocker file IDs encode the worker object identity. Inspector/staging reads go back through the live lease; no plaintext image or decrypted cache is created.
6. **Restart/deletion/failure:** The lease is process-local and removed on failure or source deletion. After coordinator restart it cannot be reconstructed from durable state because neither the password nor unlock selector is persisted; re-add/probe/unlock the source again.

If unlock succeeds but no filesystem root is enumerable, source admission fails instead of creating an apparently indexed source from the raw `decrypted:volume` projection. The lower-level bridge test may still use that projection to prove authenticated random access.

## Ordinary image path and remaining work

Unencrypted disk-image ingestion still uses the established `tsk_loaddb` catalog and `tsk.sqlite` content adapters. The TSK worker is therefore not yet a universal image backend. Replacing that path requires coordinator-owned paged catalog ingestion, bounded reads for all image-backed content, complete companion/attribute semantics, restartable handle strategy, and parity tests before removing the SQLite seam.

Release gaps also include:

- production builds and runtime dependency packaging on Linux, Windows and macOS;
- reviewed capability results beyond raw/split-raw (E01/AFF/VMDK/VHD/VHDX remain on the ordinary image path or unsupported according to existing admission rules);
- broader filesystem/volume-system, corruption, bad-sector and cancellation corpora;
- split-image BitLocker range support or an explicit permanent exclusion;
- sandbox/resource enforcement and stderr capture in the coordinator client;
- cross-tool object/count comparison and hostile native fuzz/sanitizer runs; and
- end-to-end known-answer source admission on every supported release platform.

The synthetic fixture backend remains test scaffolding only and must never be reported as native image support.
