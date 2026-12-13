# Android Analyzer (ALEAPP adapter)

`postmortem-android-aleapp` is an isolated `postmortem.plugin/v1` worker for a separately packaged [ALEAPP](https://github.com/abrignoni/ALEAPP) executable. It runs ALEAPP against coordinator-staged Android evidence, retains the generated HTML report, normalizes bounded TSV exports into selected mobile artifact families, and converts ALEAPP's `_Timeline/tl.db` rows into `timeline.event` records.

The adapter is Apache-2.0. ALEAPP is an independent MIT-licensed project and is **not vendored or downloaded by this crate**.

## Autopsy parity researched

Autopsy 4.23's **Android Analyzer (aLEAPP)** is a data-source ingest wrapper around its bundled 64-bit Windows `aleapp.exe`. It:

- runs on `.tar` and `.zip` acquisitions found in logical-file data sources or images;
- can construct a staged `fs` tree from an image after identifying Android via filesystem type or indicators such as `/system/build.prop`, `/data/system/packages.xml`, and the Android settings database;
- invokes ALEAPP with `-t <fs|tar|zip> -i <source> -o <output> -w`;
- converts configured TSV exports into extracted-content artifacts and relationships;
- registers the generated `index.html` as the ALEAPP report.

This worker preserves that external-tool boundary while adding explicit version/hash capability reporting and resource controls. Unlike Autopsy's packaged executable, it is platform-neutral when the administrator supplies a compatible ALEAPP binary for the host.

Primary references:

- [Autopsy 4.23 Android Analyzer (aLEAPP)](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/aleapp_page.html)
- [Autopsy 4.23 `ALeappAnalyzerIngestModule.java`](https://www.sleuthkit.org/autopsy/docs/api-docs/4.23.0/_a_leapp_analyzer_ingest_module_8java_source.html)
- [Autopsy `LeappFileProcessor.java`](https://raw.githubusercontent.com/sleuthkit/autopsy/develop/Core/src/org/sleuthkit/autopsy/modules/leappanalyzers/LeappFileProcessor.java)
- [ALEAPP CLI and input contract](https://github.com/abrignoni/ALEAPP/blob/main/aleapp.py)
- [ALEAPP project documentation](https://github.com/abrignoni/ALEAPP)

## Backend discovery and capability checks

The worker searches only controlled locations, in order:

1. absolute `config.backendExecutable`;
2. absolute `POSTMORTEM_ALEAPP`;
3. `aleapp`, `aleapp.exe`, `ALEAPP/aleapp`, or `ALEAPP/aleapp.exe` beside the worker.

It never searches `PATH`. Before accepting a backend it:

- canonicalizes the path and requires a regular executable file;
- caps the executable at 1 GiB;
- records its SHA-256;
- executes bounded `--version` in an isolated temporary home;
- requires the version response to identify ALEAPP.

A missing backend still produces a `ready` frame with `native_available:false`; inputs then receive `BACKEND_UNAVAILABLE`. This exposes an optional capability without pretending ALEAPP is bundled.

## Supported inputs

- extracted Android filesystem directory (`fs`) when explicitly dispatched;
- ZIP logical acquisition;
- TAR logical acquisition;
- GZIP / `.tar.gz` logical acquisition.

`technique.json` selects archive inputs. An image-ingestion coordinator must first identify Android evidence and stage only the required logical tree in a read-only, bounded directory. The worker rejects a symlink input and any symlink below a staged directory, so ALEAPP cannot follow a staged path outside the evidence root.

The adapter deliberately does **not** expose ALEAPP's `raw` or arbitrary single-file modes. It never passes image passwords, private keys, BitLocker keys, Signal recovery keys, profiles, case-data files, or `--custom_artifacts_path`. It therefore does not decrypt encrypted images, encrypted application stores, or Signal backups. It never modifies staged evidence.

## Protocol configuration

All keys are optional; unknown keys fail closed.

```json
{
  "backendExecutable": "/opt/postmortem/aleapp",
  "outputDirectory": "/case/tmp/aleapp",
  "inputType": "auto",
  "maxInputBytes": 549755813888,
  "maxInputFiles": 1000000,
  "maxOutputBytes": 68719476736,
  "maxOutputFiles": 500000,
  "maxArtifacts": 1000000,
  "maxTsvBytes": 134217728,
  "maxTimelineBytes": 8589934592,
  "maxTimelineRowBytes": 8388608,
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

- `report.aleapp` and a `derived_file` entry point with relationship `aleapp_html_report`;
- selected normalized families:
  - `mobile.message`
  - `mobile.call`
  - `mobile.contact`
  - `mobile.location`
  - `mobile.application`
  - `mobile.network`
  - `mobile.account`
  - `mobile.device`
- `mobile.android.artifact` for other bounded TSV rows unless disabled;
- `timeline.event` for bounded rows from `_Timeline/tl.db`.

Every record carries the coordinator source, ALEAPP report-relative file, TSV row number or SQLite rowid, source-file value when ALEAPP supplied one, adapter version, and ALEAPP version plus executable SHA-256. Raw timestamps are retained. UTC normalization occurs only for values with an explicit offset/`UTC` marker or a plausible Unix epoch; timezone-free strings remain raw rather than being mislabeled UTC.

Password, passcode, credential, token, OAuth, bearer, cookie, API-key, client-secret, recovery-key, private-key, and encryption-key columns are replaced with `[REDACTED]` in normalized output, including nested timeline JSON fields. Private message bodies and other evidence remain available and carry `private` or `restricted` sensitivity. The retained ALEAPP HTML report is marked `restricted` and explicitly declares that it can contain **unredacted evidence**.

The derived entry points at `index.html`; the coordinator must preserve the entire report directory because the HTML references sibling assets and exports.

## Safety and limits

- Backend stdout/stderr are redirected away from protocol stdout into the controlled output root.
- The child receives a minimal environment (`PATH`, locale, UTC, isolated `HOME`) rather than coordinator credentials or proxy variables.
- Input/output bytes and files, TSV bytes, timeline database bytes, individual timeline JSON payload bytes, field bytes, artifact count, protocol bytes, memory, CPU time, and wall time are bounded.
- The child is placed in its own process group on Unix. Cancellation, timeout, backend failure, or output-limit violation kills the group and removes partial output.
- Output walks do not follow symlinks.
- The command line contains only `-t`, `-i`, `-o`, and Autopsy's `-w`; no credential, decryption, custom-code, or network option is accepted.
- `network:false` is the contract. Clearing environment variables is not a network sandbox; the coordinator must deny network access to both worker and ALEAPP process.

## Deterministic tests

`fixtures/fake_aleapp.py` is a no-network backend that rejects any command-line option beyond the approved four. Tests cover:

- capability/version/SHA-256 reporting;
- HTML report retention and linkage;
- messages, calls, contacts, locations, applications, networks, accounts, devices, and timeline normalization;
- Android source-file and row provenance;
- top-level and nested secret redaction;
- honest timestamp handling;
- read-only evidence behavior;
- missing backend behavior;
- in-flight cancellation and partial-output cleanup;
- report output and timeline-row limits;
- manifest validation.

## Integration requirements

This package intentionally changes only `techniques/android-aleapp/**`. A later coordinator integration should:

1. register `org.postmortem.android.aleapp` as an **opt-in** external-backend technique;
2. package a compatible ALEAPP executable beside the worker or configure an administrator-controlled absolute path;
3. dispatch `.zip`/`.tar` acquisitions, or stage an Android logical tree after checking indicators such as `build.prop`, `packages.xml`, or the settings database;
4. preserve the complete report directory referenced by `aleapp_html_report`;
5. register the declared output types and honor sensitivity/provenance;
6. enforce worker and child-process network denial plus filesystem isolation.

## Known limitations

- This is an adapter, not a reimplementation. Coverage and output schemas vary with the supplied ALEAPP version and its artifact modules.
- Generic TSV classification is conservative and filename/header based. Unclassified rows retain original bounded fields as `mobile.android.artifact`.
- ALEAPP's report can contain secrets not represented by recognizable normalized column names; the report is therefore restricted, not sanitized.
- The adapter does not decrypt evidence, accept recovery keys, load third-party artifact code, or process raw/E01 images directly.
- Timeline rows exist only for ALEAPP modules configured for timeline output; they are not a complete duplicate of every TSV record.
