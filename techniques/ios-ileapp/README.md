# iOS Analyzer (iLEAPP adapter)

`postmortem-ios-ileapp` is an isolated `postmortem.plugin/v1` worker that runs a separately packaged [iLEAPP](https://github.com/abrignoni/iLEAPP) executable against a coordinator-staged iOS acquisition. It preserves iLEAPP's HTML report, normalizes bounded TSV exports into typed mobile artifacts, and normalizes iLEAPP's `_Timeline/tl.db` rows into `timeline.event` records.

The adapter is Apache-2.0. iLEAPP is an independent MIT-licensed project and is **not vendored by this crate**.

## Autopsy parity researched

Autopsy 4.23 documents its iOS Analyzer as an iLEAPP wrapper for logical iOS acquisitions. It runs on `.tar`/`.zip` logical files or a staged filesystem from an image, places converted results under `Results -> Extracted Content`, and registers the generated HTML report. Its wrapper invokes iLEAPP with `-t <fs|tar|zip> -i <source> -o <output>` and recursively processes selected TSV exports.

Primary references:

- [Autopsy 4.23 iOS Analyzer (iLEAPP)](https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/ileapp_page.html)
- [Autopsy 4.23 `ILeappAnalyzerIngestModule.java`](https://www.sleuthkit.org/autopsy/docs/api-docs/4.23.0/_i_leapp_analyzer_ingest_module_8java_source.html)
- [Autopsy `LeappFileProcessor.java`](https://raw.githubusercontent.com/sleuthkit/autopsy/develop/Core/src/org/sleuthkit/autopsy/modules/leappanalyzers/LeappFileProcessor.java)
- [iLEAPP CLI](https://github.com/abrignoni/iLEAPP/blob/main/ileapp.py)
- [iLEAPP artifact/output metadata](https://github.com/abrignoni/iLEAPP/blob/main/admin/docs/artifact_info_block.md)

## Backend discovery and capability checks

The worker searches only controlled locations, in order:

1. absolute `config.backendExecutable`;
2. absolute `POSTMORTEM_ILEAPP`;
3. `ileapp`, `ileapp.exe`, `iLEAPP/ileapp`, or `iLEAPP/ileapp.exe` beside the worker.

It does not search `PATH`. Before accepting a backend it:

- canonicalizes the executable and requires a regular executable file;
- caps the executable at 1 GiB;
- hashes it with SHA-256;
- runs bounded `--version` capability probing;
- requires the version output to identify iLEAPP.

A missing backend still yields a `ready` frame with `native_available:false`, followed by `BACKEND_UNAVAILABLE` for inputs. This lets a coordinator show the optional capability without pretending iLEAPP is bundled.

## Supported inputs

- extracted filesystem directory (`fs`) when explicitly dispatched by the coordinator;
- ZIP logical acquisition;
- TAR logical acquisition;
- GZIP / `.tar.gz` logical acquisition.

Automatic file selection in `technique.json` covers archive inputs. A filesystem or image ingestion coordinator must stage the selected iOS files into a read-only directory and explicitly dispatch that directory. The worker rejects symbolic links anywhere in such a directory so iLEAPP cannot follow a staged path outside the evidence root.

This adapter intentionally does **not** pass `--itunes_password`, keychain files, raw-image passwords, private keys, BitLocker keys, custom artifact code, or any other credential/decryption option. It does not support iLEAPP `raw`, `itunes`, or arbitrary `file` mode. It never modifies staged evidence.

## Protocol configuration

All keys are optional. Unknown keys fail closed.

```json
{
  "backendExecutable": "/opt/postmortem/ileapp",
  "outputDirectory": "/case/tmp/ileapp",
  "inputType": "auto",
  "maxInputBytes": 549755813888,
  "maxInputFiles": 1000000,
  "maxOutputBytes": 68719476736,
  "maxOutputFiles": 500000,
  "maxArtifacts": 1000000,
  "maxTsvBytes": 134217728,
  "maxTimelineBytes": 8589934592,
  "maxFieldBytes": 1048576,
  "timeoutSeconds": 7200,
  "backendMemoryMb": 4096,
  "pollMillis": 100,
  "emitTimeline": true,
  "normalizeGenericTsv": true
}
```

`inputType` is `auto`, `fs`, `zip`, `tar`, or `gz`. Explicit input types must agree with whether the staged path is a file or directory.

## Output contract

The worker emits:

- `report.ileapp` for the retained HTML report;
- one `derived_file` frame for its `index.html`, with relationship `ileapp_html_report`;
- selected typed records:
  - `mobile.message`
  - `mobile.call`
  - `mobile.contact`
  - `mobile.location`
  - `mobile.application`
  - `mobile.network`
  - `mobile.account`
  - `mobile.device`
- `mobile.ios.artifact` for other bounded TSV rows (unless disabled);
- `timeline.event` for rows in iLEAPP's `_Timeline/tl.db`.

Every normalized artifact includes the coordinator source path, original iLEAPP report-relative file, TSV row number or SQLite rowid, iLEAPP version and SHA-256, adapter version, raw timestamp when present, normalized UTC timestamp when the value can be interpreted safely, and sensitivity (`private` or `restricted`). Source-file columns emitted by iLEAPP are preserved in provenance.

Columns whose names indicate passwords, passcodes, credentials, access/refresh/session tokens, secrets, private/encryption keys, or keychain values are replaced with `[REDACTED]`. Message bodies and other private evidence are not silently discarded; they are emitted with `restricted`/`private` sensitivity.

## Safety and resource behavior

- stdout is JSONL protocol only; backend stdout/stderr go to bounded files inside the controlled output root;
- the backend receives a minimal environment (`PATH`, locale, UTC, an isolated `HOME`) rather than inheriting coordinator credentials or proxy variables;
- input and output bytes/files, individual TSV size, field size, artifacts, protocol bytes, memory, CPU time, and wall time are bounded;
- the backend is started in its own process group on Unix; cancellation, timeout, and output-limit violations kill the group;
- partial output is deleted on cancellation, backend failure, limit violation, or normalization failure;
- output walks never follow symlinks;
- the command contains only `-t`, `-i`, and `-o`; no credential, decryption, network, or custom-code switches are accepted;
- `network:false` declares the technique contract. The coordinator sandbox must enforce network denial for the independent Python backend.

## Deterministic tests

`fixtures/fake_ileapp.py` is a no-network fixture backend. Protocol tests cover:

- capability/version/hash reporting;
- report retention and derived report linkage;
- message, call, location, device, and timeline normalization;
- timestamp and source-row provenance;
- secret-column redaction;
- read-only staged evidence;
- missing backend behavior;
- in-flight cancellation and process cleanup;
- output-limit cleanup;
- manifest validation.

## Integration requirements

This package deliberately does not edit `apps/api` or `apps/web`. A coordinator integration should:

1. register `org.postmortem.ios.ileapp` as an **opt-in** external-backend technique;
2. package a compatible iLEAPP executable beside the worker, or expose an administrator-controlled absolute path;
3. stage archive inputs read-only, or construct a bounded symlink-free filesystem directory for image inputs;
4. preserve the entire report directory when consuming the `ileapp_html_report` entry point (the HTML references sibling assets and `_TSV Exports`);
5. register all declared output types and retain sensitivity/provenance fields;
6. sandbox the worker and backend with network disabled.

## Known limitations

- This is an adapter, not a reimplementation of iLEAPP. Artifact coverage varies with the packaged iLEAPP version and selected artifact modules.
- Generic TSV classification is intentionally conservative and filename/header based. Original fields and report provenance remain available when a row does not map to a selected mobile type.
- The adapter does not decrypt iTunes backups, encrypted images, keychains, or application databases.
- It does not directly open raw/E01/APFS images. The coordinator must provide a logical archive or staged filesystem.
- A `derived_file` frame points to the report entry point; integration must preserve the report directory, not copy only `index.html`.
