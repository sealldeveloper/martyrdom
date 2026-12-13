# Android APK Analysis

`org.postmortem.android.apk` is a bounded, read-only, file-mode Martyrdom technique for Android application packages. The executable is `postmortem-android-apk` and speaks `postmortem.plugin/v1` JSONL.

It is intended for extracted Android system/application trees and standalone APK evidence such as the packages in `25-Kashi/donotredeem`. It never installs, executes, extracts, decompiles, or sends an APK to another service.

## Evidence covered

- ZIP central-directory inventory, compression sizes, CRC-32 values, encrypted-entry count, and duplicate/path-anomaly detection.
- Binary `AndroidManifest.xml` string pools, resource maps, typed values, elements, and attributes without `aapt`, `apkanalyzer`, Java, or Android SDK tools.
- Package/version/SDK/application flags including `debuggable`, `allowBackup`, `usesCleartextTraffic`, and `testOnly` when explicitly present.
- Declared permissions, application components, explicit export/enable state, manifest permissions, intent-filter actions/categories/data.
- Primary and secondary `classes*.dex` inventory.
- ABI and native-library inventory for conventional `lib/<abi>/*.so` entries.
- Signing-certificate SHA-256, subject, issuer, and serial from APK Signature Scheme v2/v3 signing blocks and discoverable v1 JAR/PKCS#7 certificate sequences.
- Bounded review findings for explicit debug/test/backup/cleartext settings, sensitive permissions, explicitly exported components lacking a component or application manifest permission, and unusual executable/archive paths.

## Artifact contract

| Type | Meaning |
|---|---|
| `mobile.application_manifest` | One package-level summary, archive inventory, DEX/native inventory, and signing certificate metadata. |
| `mobile.application_permission` | One explicitly declared permission. `dangerous_or_sensitive` is a review hint, not proof of abuse. |
| `mobile.application_component` | One activity, alias, service, receiver, or provider with explicit manifest and intent-filter evidence. |
| `analysis.mobile_finding` | A bounded review observation. Findings do not claim that a weakness is remotely exploitable. |

All rows are category `data`, sensitivity `restricted`, and identify the original APK plus a manifest/archive locator. No timestamps are invented: APK ZIP timestamps and certificate validity are deliberately not promoted to event time.

## Safety and honesty boundaries

- Inputs must be regular files and are limited to 2 GiB by default and hard ceiling.
- Archive count, manifest bytes, certificate/signing-block bytes, artifact count, protocol output, and parser loops are bounded.
- ZIP entries are never written to disk. Only the manifest and bounded signature files are decompressed in memory.
- Archive paths are treated as strings; traversal-looking paths are reported, never followed.
- Resource references such as `@0x7f...` are retained. This technique does not decode `resources.arsc`, so referenced labels and boolean resources are not guessed.
- Omitted manifest values remain `null`; Android platform defaults are not silently substituted.
- Exported-component findings use only explicit `android:exported="true"` and account for an application-level manifest permission. Runtime checks and component implementation still require review.
- DEX/native inventory is structural. No instruction, API, obfuscation, packer, or malware claim is made.
- Split APKs are parsed independently. This version does not merge base/config/dynamic-feature manifests into a synthetic installed-app view.
- APK Signature Scheme v4 `.idsig` sidecars and source-stamp proof validation are not implemented. Certificate digests identify embedded certificates; they do not establish trust or verify the full APK signature.

## Selectors

Selectors match `.apk` files in Android installation/system and application-oriented paths, plus tightly depth-bounded standalone source roots. They are path-aware to avoid treating every ZIP-like file as an APK.

## Configuration

- `maxArtifacts` (default 250,000; hard maximum 1,000,000)
- `maxInputBytes` (default/hard maximum 2 GiB)
- `maxEntries` (default 100,000; hard maximum 250,000)
- `maxManifestBytes` (default 16 MiB; hard maximum 64 MiB)
- `progressInterval` (default 500 entries)

## Validation

```bash
./release-validate.sh
```

For optional read-only live-corpus validation:

```bash
POSTMORTEM_ANDROID_APK_CORPUS="$HOME/Documents/CTFs/25-Kashi/donotredeem" \
  cargo test --test live_corpus -- --ignored --nocapture
```

Development validation used, without modifying evidence:

- `~/Documents/CTFs/25-knight/knights_droid.apk`: package `com.knightctf.knights_droid`, SDK 25/34, three DEX files, Android debug certificate SHA-256, and explicit debuggable/backup/export evidence.
- `~/Documents/CTFs/25-Kashi/donotredeem/.../com.discord.../base.apk`: package `com.discord`, version `246.23 - Stable`, SDK 24/34, 7,073 entries, four DEX files, one signing certificate, 33 permissions, and 80 components.
