# Android core analyzer

Read-only, bounded Android artifact parser for `martyrdom.plugin/v1`. It is the Martyrdom core equivalent of Autopsy 4.23's legacy **Android Analyzer**, not an aLEAPP replacement. Autopsy documents the legacy module as a starting point for physical/file-system Android acquisitions, with SMS/MMS, calls, contacts, browser/Maps GPS, legacy network-location caches, and selected application data. Android and vendor schemas vary, so this parser discovers tables and columns and records explicit supported partial-schema observations rather than treating one expected schema as universal. Input-level parse/resource errors are fatal, not warning-success results.

## Parsed evidence

| Input | Output | Notes |
|---|---|---|
| `accounts.db`, `accounts_ce.db`, `accounts_de.db` | `mobile.account` | Account name/type, metadata, and readable `password`, `authtokens`, and `extras` values emitted verbatim (bounded). |
| `mmssms.db`, `telephony.db` | `communications.message` | SMS plus MMS PDU/address/part metadata. MMS binary payloads are omitted; text parts are bounded. |
| `calllog.db`, `call_log.db`, `logs.db`, supported call tables in contacts DBs | `communications.call` | Number, direction, time, duration, cached contact/location and subscription metadata. |
| `contacts.db`, `contacts2.db` | `communications.contact` | Modern `contacts`/`data`/`mimetypes` and legacy `people`/`phones`/`contact_methods` layouts. |
| `WifiConfigStore.xml`, `wpa_supplicant.conf` | `network.wifi` | SSID/BSSID/configuration metadata and readable PSKs, WEP keys, passwords, and private-key/certificate fields emitted verbatim (bounded). |
| `packages.xml` (text XML or ABX v0), `packages.list`, Play Store `library.db` | `software.package` | Registered package metadata or Play ownership/purchase metadata; not proof of execution or runtime install state. |
| `notification_policy.xml` (**ABX v0 only**) | `mobile.notification_policy` | Stored DND/global/package/channel/group settings with validated package/component context and opaque source-scoped joins; not runtime effectiveness, delivery or installation proof. See [the dedicated contract](docs/notification-policy.md). |
| `browser.db`, `browser2.db` | `web.history`, `web.bookmark` | AOSP Browser combined and split history/bookmark layouts. |
| `da_destination_history` | `geo.location` | Google Maps destination and route-source coordinates. E6 coordinates are normalized. A destination record does not prove arrival. |
| `CachedGeoposition*.db` | `geo.location` | Browser cached positions from `CachedPosition`. |
| `cache.wifi`, `cache.cell` | `geo.location` | Legacy Android big-endian `LocationCache` records, including the BSSID/cell key, accuracy, confidence, and raw/UTC origin time. |

Every SQLite database is opened `READ_ONLY`, `NO_MUTEX`, `query_only`, and with `trusted_schema=OFF`. Actual table/column names and `PRAGMA user_version` are recorded in provenance. Timestamps retain the raw integer and add UTC only when the unit can be conservatively inferred. Coordinates are validated as WGS84. User communications, contacts, account names, Wi-Fi identifiers, browsing, and locations are marked sensitive.

## Protocol

```jsonl
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"demo","config":{"maxArtifacts":250000,"maxInputBytes":4294967296,"maxDirectoryFiles":4096}}
{"type":"input","input_id":"sms","staged_path":"/staging/mmssms.db","companions":["/staging/mmssms.db-wal"],"metadata":{"source_path":"data/user_de/0/com.android.providers.telephony/databases/mmssms.db"}}
{"type":"finish"}
```

A deliberately staged directory is also accepted by the worker. It is traversed without following symlinks, only recognized basenames are opened, files and cumulative bytes are capped, and a recognized child's parse/resource/unsupported/I/O failure propagates as a fatal directory-input error. Only unselected filenames are ignored; explicit row/schema warnings remain separate. The bundled manifest remains `file` mode so normal ingestion stages precise files and their SQLite companions rather than handing an entire acquisition to the plugin.

The stdin reader uses **64-KiB command frames and an eight-slot synchronous bounded queue**. It backpressures eager writers rather than rejecting/discarding pipelined inputs; clients must drain stdout concurrently. Cancellation is sticky for the process once the reader observes it, and parser loops check it per row/event/record. A cancel behind unread frames cannot overtake prior pipelined commands or a blocked queue send: no wall-clock observation bound is claimed; a supervising host can stop the worker for immediate termination. Use a fresh process after cancellation. Oversized/malformed command diagnostics are fixed codes, not raw source text. **Every PluginError is nonrecoverable**: the worker attempts a fatal `recoverable:false` error frame, exits nonzero and **never emits complete for a failed/cancelled input**. A full/broken output stream may prevent even the error frame, but still exits nonzero. Prior streamed artifacts are incomplete; queued inputs need not receive invented completions. Explicit `Warning` observations remain nonfatal. `maxArtifacts`, `maxInputBytes`, `maxDirectoryFiles`, text/XML caps, XML event limits, MMS text limits, cache record/key limits and the **256-MiB process output limit** remain enforced. Stdout is JSONL protocol only; diagnostics go to stderr. Optional start config `maxOutputBytes` is a **main/protocol-only reduction** of the 256-MiB cumulative output ceiling (positive integer, at most 268435456, includes ready/progress/error/complete frames); invalid values fail. It does not change library `ParseConfig` or default output serialization. A cap too small for fatal diagnostics still causes nonzero exit, never an empty successful completion.

## Build and verify

```bash
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```

Validate `technique.json` against `../manifest.schema.json` before catalog integration. The existing generic API catalog discovers this package at startup; live cached selectors/declared outputs require a **parent-managed idle lifecycle reload after acceptance** before new outputs are scheduled. This isolated package does not edit shared API/web code, restart the API or ingest evidence.

## Deliberate gaps

- This is not exhaustive and does not run aLEAPP. App-specific WhatsApp, Signal, Facebook, Viber, Skype, Line, vendor dialer/messaging, protobuf, backup, and cloud formats remain separate techniques.
- No device acquisition, rooting, ADB access, filesystem mounting, credential decryption, Android Keystore access, deleted-row/WAL carving, or network lookup is performed.
- MMS payload BLOBs, contact photos, browser favicon/thumbnail BLOBs, and opaque SQLite BLOBs are omitted; readable account credentials (`password`, `authtokens`, `extras`) and Wi-Fi credential fields are preserved verbatim (bounded).
- MMS layouts that store relationships outside the standard `pdu`/`addr`/`part` tables, modern RCS, encrypted messaging databases, and vendor-specific schemas may yield partial-schema warnings.
- Package parsing is metadata-only. packages.xml support covers root-level `package` attributes, not nested signing certificates/keys, permission grants/policy, per-user package restrictions, shared-user definitions or renamed/updated-package history. APK manifests, signatures, permissions, and native code require dedicated file/APK techniques.
- Google Maps destinations indicate a selected/planned destination, not proof that the device traveled there. `cache.wifi`/`cache.cell` are legacy network-provider caches and are not expected on modern Android versions.
- Directory input is a manual protocol capability; automatic scheduling uses the manifest's path-constrained exact file selectors.

## packages.xml ABX support and validation

The existing `org.martyrdom.android.core` executable
`martyrdom-android-analyzer` accepts both textual XML and Android Binary XML
**ABX version 0** under the unchanged `packages.xml` selector and
`software.package` output contract. This is not APK binary resource XML (AXML).
No second technique or API/catalog change is introduced. The strict wire layer is now the shared private `src/abx.rs`, extracted from the existing packages reader and reused by the notification-policy visitor. `packages_abx.rs` is a thin packages visitor, not another decoder. The original reader was independently implemented after inspecting the repository's AppOps decoder; AppOps was neither modified nor imported. The AOSP ABX parser/serializer was
consulted for wire syntax only, notably unsigned 16-bit byte-array lengths:
`https://android.googlesource.com/platform/frameworks/base/+/4ccea8796991d678ead4399130ec31edf63ff4fa%5E%21/`.
No AOSP implementation code was copied.

Package name, code/resource/native-library paths, version code/name, UID/shared
UID, installer, enabled state, flags and legacy timestamps use the existing XML
field mapping. Only allowlisted package attributes survive decoding; unknown
attributes, nested signing-key/certificate bodies and credential material are
not emitted. `userId` here is a package UID, **not** an Android multi-user ID.
Nested user and permission-policy state is not currently parsed. Registered code
paths are recorded locations, not filesystem existence or execution proof.
The existing XML aliases `ft`/`it` → `first_install_time_raw` and `ut` →
`last_update_time_raw` are preserved. On some Android versions `ft` is a package
file timestamp, so the legacy output name alone does not establish first install.
Typed ABX integers are consumed numerically (never reparsed as hexadecimal);
legacy XML timestamp strings retain their hexadecimal interpretation.

ABX-only additive provenance keys are `format:android_abx_v0`, `byte_offset`,
`byte_length` and `source_sha256`; they identify the exact package tag through its
matching end tag and hash the entire source. Existing `source`, `table`, `rowid`
and `/packages/package[n]` pointer remain. Text XML/list and other parser outputs
omit these optional fields, preserving their serialized shape. ABX error code is
`MALFORMED_ABX`; errors never interpolate raw source strings. The complete ABX
document and selected value types are validated before any artifact is emitted.
Emission may still stop at cancellation/artifact/output limits.

The ABX parser checks cancellation per event and package. Bounds are 128 MiB
input (or the lower configured limit), 1,000,000 events, depth 64, 50,000 package
records, 256 attributes/tag, 256-byte tag/attribute names, 8192-byte selected
strings, 32767 interned strings and 16 MiB decoded intern pool. The shared wire layer additionally bounds total selected data to **64 MiB** for packages and nodes to 500,000 (within the existing event ceiling), preventing interned-reference amplification; an exceeded bound is an explicit fatal `MALFORMED_ABX` resource error before emission. Opaque byte
arrays use the wire format's unsigned 16-bit length (maximum 65535 bytes). ABX uses strict modified UTF-8, including surrogate pairs. Malformed
references, type mismatches, duplicate/late attributes, mismatched tags,
truncation, trailing data and exceeded bounds fail explicitly. Unknown ABX event
types fail rather than being guessed. Raw decoder values have no Debug or
Serialize implementation. Signing/unknown byte arrays are skipped, not rendered.

Package XML/list reads now require bounded regular non-symlink files and verify
identity, length and mtime around the read. Linux uses O_NOFOLLOW/O_NONBLOCK/
O_NOATIME without permission changes or a weaker fallback. Ordinary races are
detected; a privileged adversary able to restore timestamps is out of scope.
No original corpus is copied, staged, modified or ingested by validation. The
schema `schemas/software.package.packages.v1.json` covers package-file outputs;
it does not claim to validate Play `library.db` observations or other families.

From repository root (Python validation requires `jsonschema`):

```bash
cargo test --locked --manifest-path techniques/android-analyzer/Cargo.toml
MARTYRDOM_PACKAGES_CORPUS=/original/data/system/packages.xml \\
  cargo test --locked --manifest-path techniques/android-analyzer/Cargo.toml readonly_packages_corpus -- --ignored --nocapture
CARGO_BUILD_JOBS=1 cargo build --locked --release --manifest-path techniques/android-analyzer/Cargo.toml
python3 techniques/android-analyzer/scripts/validate_packages.py \\
  --binary techniques/android-analyzer/target/release/martyrdom-android-analyzer \\
  --corpus /original/data/system/packages.xml
```

The ignored corpus test reproduces the old text-only quick-xml loop directly
against in-memory bytes from a no-atime handle, reports only its package count
and error flag, then validates ABX parsing and unchanged atime. The Python check
validates the current manifest, unchanged package contract/schema, positive XML/ABX attribute parity, a pre-refactor **complete package artifact/provenance golden**, negative schema cases, every emitted corpus artifact, byte spans, source hash and unchanged atime. It prints counts/field coverage only, never package
names, paths, attributes, opaque strings, hashes or raw protocol frames.
API executable resolution prefers `target/release` over `target/debug`: build and
validate the release binary before a later parent-owned API integration retest.
No API restart or ingestion is part of these commands.

Parent-owned acceptance task `b4ed883ea` completed with exit 0: locked tests
passed (4 unit, 6 existing core, 6 ABX, 2 protocol; the explicit corpus test is
ignored in the default suite), the explicit no-atime corpus test passed, and the
release build passed. Manifest/schema/parity checks and both negative schema
cases passed. The supplied 393790-byte packages.xml produced **247 package
observations**, all schema-valid with ABX span/hash provenance and unchanged
atime. Replaying the former text-only XML loop produced **0 packages and an XML
error**, establishing the previously missing coverage. The corpus contained no
emitted enabled, version-name or installer fields; support for these is synthetic
coverage only. This result is file-parser validation, not API ingestion or broad
Android acquisition validation.

## Research basis

- Autopsy 4.23 Android Analyzer user documentation: `https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/android_analyzer_page.html`
- Autopsy legacy Android analyzers under `InternalPythonModules/android` (contacts, calls, text messages, browser location, installed applications).
- AOSP Browser provider schemas and AOSP `LocationCache` format. The implementation is original GPL-3.0-only Rust code and does not copy or bundle Autopsy/aLEAPP code.
