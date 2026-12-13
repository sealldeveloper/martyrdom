# Android stored notification policy (ABX v0)

This extends the existing `org.postmortem.android.core` / `postmortem-android-analyzer` **0.1.0** technique. No new technique identity, API/UI edit or default-selection policy is introduced, and no restart or ingestion is performed here. The live API caches manifests/selectors/declared outputs at startup: a **parent-managed idle lifecycle reload is required after package acceptance** before using the new selector/output against the app; no API binary edit is implied by generic discovery. Two exact basename selectors cover `notification_policy.xml` under `/data/system/`, or an explicitly bounded source root, with maximum **8 MiB**. The new output is **`mobile.notification_policy`**. Existing packages XML/ABX/list and all other source selectors/output mappings remain separate.

Only **ABX version 0** `notification-policy` documents are supported for this source. Despite the `.xml` filename, text XML policy is explicitly rejected with `UNSUPPORTED_INPUT`; no text-policy parity or universal Android/OEM schema claim is made. APK binary resource XML (AXML) is a different format.

## Observations, not runtime conclusions

All output is `sensitive` and explicitly states:

* `analysis_basis:stored_configuration`;
* `runtime_effectiveness`, `notification_delivery`, `installation_state`: **`not_established`**;
* numerics are observed wire-typed values, not guessed defaults, enum names, epochs, installation state or effectiveness.

One observation is emitted per supported source node. Supported `record_kind` values:

| Kind | Exact source path | Selected configuration |
|---|---|---|
| `global_allow` | `/notification-policy/zen/allow` | calls, repeatCallers, messages, reminders, events, callsFrom, messagesFrom, alarms, media, system, convos, convosFrom, priorityChannelsAllowed |
| `global_disallow` | `/notification-policy/zen/disallow` | visualEffects |
| `dnd_channel_state` | `/notification-policy/zen/state` | areChannelsBypassingDnd |
| `automatic_rule` | `/notification-policy/zen/automatic` | observed enabled/zen/creationTime and numeric/boolean rule/policy/visual flags listed by the schema |
| `lockscreen` | `/notification-policy/allow-secure-notifications-on-lockscreen` | value |
| `package` | `/notification-policy/ranking/package` | UID, show_badge, app_user_locked_fields and persisted message/bubble classification flags |
| `channel` | `/notification-policy/ranking/package/channel` | importance, orig_imp, usage, content_type, flags, show_badge, lights, light_color, vibration_enabled, fgservice, blockable_system |
| `channel_group` | `/notification-policy/ranking/package/channelGroup` | blocked, locked |

`settings_raw` includes **only present, allowlisted** numeric/boolean attributes. No absent setting receives a default. Each value carries its actual wire type (`boolean`, `int32`, `int32_hex`, `int64`, `int64_hex`). Integers are exact **decimal strings**, avoiding JSON/JavaScript 64-bit precision loss; typed hexadecimal values are consumed numerically, never reparsed as textual hexadecimal. Booleans remain booleans. `creationTime` stays uninterpreted: no unit/epoch assumption or normalized timestamp is emitted. The observed source spelling **`shoePeek`** is preserved, not silently repaired to another field name. Wrong types for selected numeric/boolean fields fail explicitly before any policy artifact is emitted.

These are saved configuration records, which may be stale, overridden or incomplete. A persisted package entry is not proof of installation, execution or current permission state. Channel importance is not proof that a notification was shown/blocked. DND state is not proof that the stored policy was active at acquisition time. AppOps permission-access/usage accounting is a different evidence family and is not duplicated or interpreted by this visitor.

## Useful context with explicit privacy boundaries

Ordinary observed Android package identifiers are retained as `package_name`, using a bounded common ASCII package grammar (or the platform identifier `android`). Automatic-rule `pkg` and flattened component `package/class` strings can also be retained after independent syntax validation. Relative class syntax remains as observed; no class resolution or installation lookup occurs. Invalid identifiers are omitted with an explicit `identifier_handling` reason, **not** copied as arbitrary text. Package/channel/group observations carry the parent package's exact `package_uid_raw` when present; it is a UID observation, not an Android multi-user number inferred from a label.

Human rule/channel/group names, descriptions, summaries, `line1`/`line2`, condition/sound URIs, contact-like identifiers, notification prose, opaque payloads and unknown values are not emitted. Delegation/listener/assistant approvals and snoozed notification contents are outside this implementation. Unknown attribute names are counted, not dumped.

Arbitrary channel/group/rule identifiers support joins through deliberately named **`*_id_hash_only_sha256`** fields; their plaintext is omitted. Package parent records join through `package_record_key_sha256`. Hash domains are length-framed and include input ID, source path/object identity and source SHA-256; channel/group joins additionally include the exact package node. They are **source/input-scoped join keys, not cross-source or cross-run identity assertions**, not proof that two records describe the same runtime object, and not encryption/anonymization. Small identifier spaces can still be guessed; output remains sensitive. A channel group reference can remain unresolved if its target is not in this saved file—no default or runtime existence is inferred.

`identifier_handling`, selected/unselected attribute counts and the fixed `omission_policy` describe what was retained, hashed or omitted. This is a specific allowlist, not general-purpose DLP: valid package/component names and caller-supplied provenance can be identifying or contain arbitrary embedded meaning. No authentication/credential material is interpreted.

## Exact source provenance

Every record carries source path/object context, parser/version, known source node path, source SHA-256 and its **0-based byte offset + exact byte length from START_TAG through the matching END_TAG**. This is binary provenance, not invented text line numbers. No timestamp is inferred from file metadata or a raw rule integer. The source digest covers the entire bounded ABX file; it is not proof of filesystem immutability.

The policy reader requires a regular file and performs an `openat` walk rejecting every symlink component and `..`; final open requires Linux `O_NOATIME | O_NOFOLLOW | O_NONBLOCK`, without weaker fallback or permission changes. Companions are rejected. Source size/mtime are checked around reads, which are capped at the lower configured limit or **8 MiB**, plus one growth-detection sentinel; cancellation is checked per read chunk. Native execution on platforms without this no-atime contract fails closed. These worker/standalone-validator controls **do not attest the API coordinator's separate whole-file staging or original-atime behavior**.

## One shared strict ABX wire decoder

The former packages-only wire reader was extracted into **`src/abx.rs`**. `packages_abx.rs` and `notification_policy.rs` are visitors over it; AppOps was not modified/imported and no third copied decoder was added.

The shared reader validates document lifecycle/root, balanced matching tags, correct token/value types, attribute placement/duplicates, unsigned intern references, strict modified UTF-8 including surrogate pairs, truncation and trailing bytes. Structural tag/end-tag/attribute names must satisfy **XML 1.0 (fifth-edition) Name grammar within the 256-byte bound**: legal Unicode, colon, dot and hyphen forms are retained where allowed; empty names, separators (`/` or backslash), NUL and invalid starts fail. Namespaces are not resolved. Consequently a raw tag named `zen/allow` or `ranking/package/channel` cannot alias a genuinely nested selected path. TEXT accepts only string/interned-string wire types with valid modified UTF-8 and XML characters—never null/numeric/boolean/opaque tokens. Opaque HEX/BASE64 payload lengths are **unsigned 16-bit**; bodies are skipped rather than rendered. Unknown event/value types fail explicitly. Cancellation is checked per event and per observation. Raw wire values have no Debug/Serialize implementation; error strings never interpolate untrusted tag/attribute/value text.

Policy limits: **200,000 events, depth 32, 20,000 total nodes, 10,000 selected nodes, 256 attributes/tag, 256-byte tag/attribute names, 8,192-byte selected strings, 32,767 intern strings, 4-MiB decoded intern pool, 8-MiB cumulative selected data**, and **64-MiB serialized policy artifacts**. Configured artifact/input limits can reduce those ceilings. The full document, selected types, identifiers and artifact budget are preflighted before policy emission. **All PluginErrors**, including ABX resource bounds encoded as malformed-data errors, cancellation, unsupported/malformed sources, source/sink I/O, JSON and output exhaustion, are nonrecoverable. The worker emits a fatal `recoverable:false` error when possible, **exits nonzero and never sends complete for that failed input**. Previously streamed records may remain as incomplete evidence; this worker does not claim rollback. Pending queued inputs can terminate without completions. A full/broken output may prevent even the fatal frame, but cannot turn the run into success. Recognized directory-child errors propagate instead of becoming warning-success results. A valid policy with no supported observation nodes produces a fixed `PARTIAL_SCHEMA` warning, not a claim of an empty/effective configuration.

Package visitor limits/mapping remain documented in the main README, with a new explicit **64-MiB cumulative selected-data bound** to prevent intern-reference amplification. Existing package semantics, order and complete source provenance are guarded by XML/ABX tests plus a full **pre-refactor golden artifact** captured before extraction. Package source/provenance still uses its own unchanged contract, not this policy schema.

The analyzer protocol was additionally bounded: **64-KiB intake frames, eight-slot synchronous queue/backpressure, 256-MiB process output**. Sticky cancel is never cleared before the next input. Eager clients must drain stdout concurrently; a cancel behind unread frames cannot preempt them or a blocked send, so no wall-clock observation bound is promised. A supervising host may terminate the worker immediately. Explicit row/schema `Warning` observations remain nonfatal and distinct from errors. Start config may strictly reduce the process-wide budget through main-only `maxOutputBytes` (1–268435456, default unchanged; includes all protocol frames). Tests force exhaustion after an emitted artifact, both when a fatal frame fits and when it cannot fit. Missing completion/nonzero exit must not be treated as successful complete analysis; hosts must not rely solely on a `stats.partial` field, which some existing hosts ignore.

## Verification and observed coverage

Synthetic Rust tests cover exact fields/types, `i64::MAX` precision, hexadecimal wire values, no invented flags, useful retained package/component context, source-scoped hash joins, omission sentinels, exact controlled spans/hash, unsupported text, malformed/duplicate/late/lifecycle/wrong-type/truncated data, depth/attribute/string/input/artifact bounds, cancellation, symlinks and atime. Shared wire tests exercise every resource bound, mid-event cancellation, opaque unsigned lengths and modified UTF-8 negatives. Protocol tests eagerly send **96 inputs + finish** successfully, check fatal sticky queued cancellation without fake pending completions, and exercise oversized-frame fixed diagnostics. A host model deliberately **ignores `stats.partial`** like the existing coordinator: policy zero-artifact precheck limits, package partial-emission limits, malformed ABX depth/data, fatal directory children and tiny output budgets must still be rejected through fatal frames/nonzero exit/missing completion. Separate regressions cover direct path aliases, empty/NUL/separator names, valid Unicode/namespace-style names, invalid TEXT types/characters, and all-error classification including sink I/O/JSON. Children have a **15-second deadline, 2-MiB stdout and 4-KiB diagnostic capture ceilings**.

From this package directory:

```sh
cargo test --offline --locked
cargo build --release --offline --locked
python3 scripts/validate_packages.py --binary target/release/postmortem-android-analyzer
python3 scripts/validate_notification_policy.py --binary target/release/postmortem-android-analyzer
```

Optional original validation is explicit, no-atime, counts-only and does not stage/copy evidence or invoke API ingestion:

```sh
python3 scripts/validate_packages.py --binary target/release/postmortem-android-analyzer --corpus /original/data/system/packages.xml
python3 scripts/validate_notification_policy.py --binary target/release/postmortem-android-analyzer --corpus /original/data/system/notification_policy.xml
```

Local debug acceptance after the fatality/structural review fixes: **45 Rust tests passed, one corpus test ignored by default**. Synthetic manifest/schema/negative checks and exact pre-refactor package golden passed. The supplied **393,790-byte packages.xml** still yielded **247** schema-valid package observations with unchanged atime.

The supplied **48,413-byte notification_policy.xml** yielded **424** schema-valid stored-configuration observations: global allow/disallow/state/lockscreen **1 each**, automatic rules **2**, package configurations **246**, channels **146**, groups **26**. There were **2,762 exact typed settings** (1,444 booleans, 1,316 int32, 2 int64), **420 retained package contexts**, **2 validated components**, **146 channel-ID hashes**, **99 group-ID hashes** and **2 rule-ID hashes**. All **73** observed channel-to-group references resolved within their saved package scope; none were inferred. Exact fixture spans, original source hash/span bounds, source identity and no-atime/stable metadata checks passed. Standalone original output was **1,075,569 framed bytes**, maximum frame **3,630 bytes**. No private package names, component classes, identifiers or configuration values are published here.

This establishes coverage of the tested stored format/fields, **not** comprehensive Android notification schemas, runtime DND effectiveness, delivered notification contents, installation state or API ingestion. Text XML, delegates/approvals, snoozed bodies, URI interpretation, vibration-effect decoding, enum/version interpretation and automatic timestamp conversion remain unsupported.
