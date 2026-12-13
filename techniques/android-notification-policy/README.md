# Stored Android notification-policy dispatch (opt-in)

`org.postmortem.android.notification-policy` version **0.1.0**, executable
`postmortem-android-notification-policy`, delegates to the existing strict
`android-analyzer` ABX visitor and shared bounded protocol engine. It selects only
`notification_policy.xml` and emits only `mobile.notification_policy`. It never
selects SQLite, package files or arbitrary XML. **Supported policy format is
Android ABX v0 only**; text XML policy is an explicit unsupported-input failure,
not a silent successful empty result.

The two manifest selectors require that exact basename plus `/data/system/`, or
an explicit source-root fallback limited to depth 16, case-insensitively, with
an **8,388,608-byte** cap. A supplied `metadata.basename` is authoritative for
UUID-renamed coordinator staging. Wrong/empty/nonstring basenames, directories,
final symlinks, nonregular inputs and companions are rejected before delegation;
invalid metadata never falls back to the staged name. Only an absent basename
uses the staged filename. Output-type allowlisting precedes frame emission.
Delegation is structurally file-only, not the core automatic-directory route:
an admitted path swapped to a directory cannot trigger child scanning. Backend
readers independently check opened regular handles. Controlled synthetic swap
regressions exercise both dispatch modes without production race hooks; core
automatic-directory behavior remains unchanged.

The shared backend, parser schemas and core identity/outputs/selectors/defaults
are unchanged. This new ID defaults off under generic discovered-technique
policy and is explicitly selectable without an API code change. Any discovery
reload and real analysis job is operator-owned, not performed by this package.
Selecting core plus this identity can analyze the same policy file twice; there
is no cross-technique deduplication promise.

## Identity, meaning and privacy

Ready frames identify **`plugin_id: org.postmortem.android.notification-policy`**
and `plugin_version: 0.1.0`. App-shaped staging inputs carry an object/input ID,
UUID path, `metadata.basename: notification_policy.xml`, source path and
`config.maxInputBytes: 8388608`. Tests model host promotion checks (ready version,
declared types, fatality and completion) and additionally exact wrapper identity;
this is not evidence of a real API ingestion.

Artifacts remain byte-for-byte backend observations: **payload
`provenance.parser: org.postmortem.android.core`** truthfully names the shared
implementation, not this scheduling identity. The wrapper schema is a local
reference to the unchanged strict canonical schema. Exact source spans/hash and
source-scoped joins remain intact. Stored DND/channel/group raw numeric/boolean
settings do not establish runtime effectiveness, notification delivery or
installation state. Creation-time numerics remain uninterpreted. Existing
validated package/component context is retained; arbitrary titles, contact-like
identifiers, condition/sound URIs and notification bodies are omitted or explicit
hash-only joins, as documented by the backend. No generalized secrecy/DLP claim
is made; see `../android-analyzer/README.md` for supported fields/omissions.

## Resource/failure contract

Start config cannot raise the **8-MiB source cap**; smaller input reductions remain
honored. Existing internal ABX depth/event/text/selected-data/record limits remain
unchanged. Shared transport: 64-KiB command frames, eight-slot bounded sync queue
(backpressure, not eager-input loss), **256-MiB cumulative framed output**, positive
configurable output reductions, sticky cancellation, manifest 512-MiB memory and
900-second host timeout. Drain stdout concurrently. Cancellation cannot preempt
unread queued frames; no bounded observation-latency claim is made.

Every parse/resource/IO/protocol/output/cancel `PluginError` is fatal: nonzero
exit, attempted fixed-code nonrecoverable error frame and **no complete for the
failed input**. If no fatal frame fits, exit remains nonzero. Previously emitted
subsets are incomplete, never successful coverage. Explicit warnings remain
separate. The explicit dispatcher requires Linux and retains the existing
no-atime/no-follow guards; other hosts fail unsupported rather than claim
unavailable access controls. This is a parser guarantee, not an end-to-end
staging-copy guarantee. No device acquisition,
service requests, decryption, config execution or corruption repair is performed.

## Verification commands (parent-run)

From repository root:

```sh
cargo test --locked --offline --manifest-path techniques/android-analyzer/Cargo.toml
cargo test --locked --offline --manifest-path techniques/android-notification-policy/Cargo.toml
cargo build --release --locked --offline --manifest-path techniques/android-notification-policy/Cargo.toml
python3 techniques/android-analyzer/scripts/validate_notification_policy.py --binary techniques/android-notification-policy/target/release/postmortem-android-notification-policy
```

Synthetic tests exercise identical delegated artifacts/provenance, exact ready
identity/declared outputs, API-shaped UUID staging, basename/type guards, input
boundary reductions/hard caps, malformed ABX, resource/output fatality (including
no room for an error frame), sticky cancel, eager 96-input+finish streaming under
bounded collection/deadline, lifecycle, symlinks/no-atime and manifest/schema
references. Core golden/fatal/protocol suites remain applicable after extraction.
No original corpus was read during this implementation. Results must be recorded
from the actual parent runs; no current PASS, production-acceptance or arbitrary
input-completeness claim is implied by these commands.
