# Android package-file dispatch (opt-in)

`org.postmortem.android.packages` version **0.1.0**, executable
`postmortem-android-packages`, is a thin dispatcher into `android-analyzer`.
It is not a second parser. It selects only `packages.xml` (supported text XML or
Android ABX v0) and `packages.list`, and emits only `software.package`.
It intentionally does **not** select `library.db` or any SQLite database.
The existing `org.postmortem.android.core` identity, selectors, default policy,
outputs, config and failure semantics are unchanged. The API's generic discovered
technique policy requires explicit selection for this new identity; no API code
or catalog mutation is needed. Discovery/reload and real runs are operator-owned,
not performed by these tests.

## Selection and protocol

The four exact manifest selectors are the two basenames, each with a constrained
`/data/system/` or `/system/` path match and an explicit source-root fallback
(maximum depth 16), ASCII case-insensitive, maximum **134,217,728 bytes**.
No extension-only, arbitrary XML or directory selector is present. Protocol
admission also rejects directories, final symlinks, nonregular files, companions,
wrong/empty/nonstring basenames and the other dispatcher's basename. A supplied
`metadata.basename` is authoritative: this supports coordinator UUID staging, but
an invalid value never falls back to the staged filename. Only when absent is the
staged filename used. Declared-output allowlisting happens before artifact frames
are written. No failed input is silently skipped. Delegation uses a **file-only**
shared parser entrypoint, never the core automatic-directory route: replacing an
admitted regular path with a directory cannot cause unrelated child scanning.
The selected backend readers also check the actual opened handle is regular and
retain their no-follow/identity guards. Deterministic synthetic swap regressions
exercise the admission/delegation boundary without production race hooks.

App-shaped JSONL (paths and identifiers below are synthetic):

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"synthetic-run","config":{"maxInputBytes":134217728}}
{"type":"input","input_id":"synthetic-input","object_id":"synthetic-file","staged_path":"/controlled/staging/uuid.bin","companions":[],"metadata":{"basename":"packages.xml","source_path":"synthetic/data/system/packages.xml"}}
{"type":"finish"}
```

Ready frames carry exact `plugin_id: org.postmortem.android.packages` and
`plugin_version: 0.1.0`. The host currently checks ready version and declared
outputs; tests additionally require exact wrapper identity. Payload
`provenance.parser` **truthfully remains `org.postmortem.android.core`**, the shared
backend, with identical artifact bytes/spans/hashes/context. `schemas/output.v1.json`
references the unchanged strict canonical schema; it is not a copied/loosened
schema. Scheduler identity and delegated parser provenance are distinct.

## Bounds and limitations

The wrapper clamps input to **128 MiB** even if start config asks for more;
lower `maxInputBytes` reductions remain effective. The shared engine retains
64-KiB intake frames, an eight-slot synchronous queue with backpressure, sticky
cancellation, a 256-MiB cumulative framed output cap (including control frames),
positive configurable output reductions, 512-MiB manifest memory and 900-second
host timeout. Clients must drain stdout concurrently. A cancel cannot overtake
unread frames behind backpressure; no bounded cancellation-observation latency
is claimed. Supervisors may terminate a worker for immediate cancellation.
Every `PluginError` is nonrecoverable: nonzero exit, attempted fixed-code fatal
error frame, **no successful complete for the failed input**. Even an output cap
that prevents the fatal frame still exits nonzero. Earlier artifacts are
incomplete and must not be promoted. Explicit row warnings remain separate.

The explicit dispatcher is Linux-only: other hosts fail unsupported rather than
inherit the backend package reader's weaker non-Linux access flags. On Linux it
uses existing bounded no-atime/final-no-follow readers; unavailable no-atime
access is a failure, not fallback evidence access. This is
parser-level evidence access, not a claim about the coordinator's staging copy.
It does not infer app installation/execution merely from configuration, repair
corrupt databases, decrypt data, acquire devices or access services. Existing
package schema/coverage/omission limitations in `../android-analyzer/README.md`
apply unchanged. Selecting both core and this dispatcher may analyze the same
file twice; no cross-technique deduplication claim is made.

## Verification commands (parent-run)

From repository root:

```sh
cargo test --locked --offline --manifest-path techniques/android-analyzer/Cargo.toml
cargo test --locked --offline --manifest-path techniques/android-packages/Cargo.toml
cargo build --release --locked --offline --manifest-path techniques/android-packages/Cargo.toml
python3 techniques/android-analyzer/scripts/validate_packages.py --binary techniques/android-packages/target/release/postmortem-android-packages
```

Synthetic tests cover payload serialization parity (text XML, ABX, list), strict
routing/type guards, UUID staging, eager 96-input backpressure with concurrent
bounded output collection/deadline, host-modeled completion/fatality/identity,
malformed ABX, input/output/artifact caps, cancellation, lifecycle, symlinks,
source atime and manifest/schema contracts. This is **modeled API-shaped protocol**,
not a real API job or ingestion. No original evidence was read during wrapper
implementation. Test/build outcomes and optional original counts must be recorded
from actual parent-run results; parser existence is not completeness proof.
