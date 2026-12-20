<div align="center">

<img src="apps/desktop/assets/martyrdom-icon.png" alt="Martyrdom logo" width="160">

# Martyrdom

A cross-platform, local-first digital-forensics workbench built in Rust.

[Downloads](https://github.com/sealldeveloper/martyrdom/releases) · [Desktop guide](apps/desktop/README.md) · [License](LICENSE)

</div>

> note from author: this is a slop description for now. the app is entirely vibecoded but i hate autopsy, that is the purpose of this project enjoy.

## Overview

The supported application is the native Rust desktop in [`apps/desktop`](apps/desktop); it embeds the coordinator from [`apps/api`](apps/api) and does not require a browser, WebView, Electron, or localhost service.

> Use Martyrdom only with evidence and systems you are authorized to examine. Source evidence is treated as read-only; recovered credentials and decrypted derivatives are sensitive case material.

## Release 1.0.3

See the [changelog](CHANGELOG.md) for the multi-image import/analysis and Compare workbench, Cypher query graph/table workbench, Xbox FATX/XTAF and ZIP disk image support, complete native C ABI and live desktop ABI session bridge, 71 added forensic and offline recovery techniques (205 packaged workers), hybrid streaming execution with direct in-process EWF/NTFS reading and restart-resume, and desktop UX/startup reliability fixes.

Release builds are produced for Linux, Windows, and macOS on x86-64 and ARM64. Linux release assets include portable archives, AppImage, Flatpak, DEB, and RPM packages. Platform packaging is automated by [Build native artifacts](.github/workflows/build-artifacts.yml).

To compare build times, run the same revision twice on the same branch with the default six targets and `linux_bundle_run` empty. A prior Linux bundle skips compilation. Check the cache status in each job summary rather than assuming the first run was cold. Compare the same architecture and runner image, and include cache transfers and packaging in the total job time. The desktop build log breaks down Cargo timings; overlapping crate durations are not additive.

To test GUI cache reuse offline, set `TEST_GUI_RELEASE=1` and run `python -B -m unittest -v test_cargo_restore.CargoRestoreTests.test_native_gui_release_cache` from `apps/desktop/scripts` on each native host. This compiles a disposable Rust fixture using the desktop release profile. Check that it ran rather than skipped: it needs the locked `itoa` crate in Cargo’s registry cache and GNU tar (`gtar` on macOS, Git for Windows tar on Windows).

For a macOS packaging check, add `"verify_archives": true` to a macOS matrix entry. This tests ZIP extraction and compares a mounted DMG with a serial build using a small fixture before compiling. Leave it unset for timing comparisons.

For a Linux-only diagnostic, add `"gui_jobs": 4` to a Linux matrix entry. This overrides the three-job limit only for GUI compilation on an exact cache hit. Compare `GUI Cargo jobs`, elapsed time and maximum RSS against a three-job exact hit on the same runner type. GNU time reports the largest process, not total concurrent memory.

The distributed Windows and macOS packages are currently unsigned; macOS builds use ad-hoc signing. New successful Actions builds include `SHA256SUMS` alongside each platform's packages; verify these checksums before use. Checksums detect corruption, not publisher identity. Some optional forensic backends are platform-dependent and fail closed when unavailable.

## Capabilities

- Native case, source, evidence-tree, artifact, timeline, search, reporting, and content-viewer workflows.
- Directory, archive, mobile-backup, logical image, and supported disk/image source handling through bounded readers and isolated workers.
- Independently packaged forensic techniques under [`techniques`](techniques).
- Browser, chat, password-store, operating-system, registry, filesystem, document, media, and mobile artifacts.
- Ephemeral secret delivery for authorized recovery workflows, including Chromium/Electron DPAPI and Linux keyrings, Windows Wi-Fi/Credential Manager/Vault, Signal SQLCipher, KeePass, legacy macOS Keychain, EFS, encrypted mobile backups, and bounded BitLocker access where the reviewed native backend is present.
- Restricted/redacted treatment for recovered secrets and decrypted derivatives.

See:

- [Desktop guide](apps/desktop/README.md)
- [Analysis and recovery](apps/desktop/ANALYSIS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Native desktop architecture](docs/NATIVE_DESKTOP_ARCHITECTURE.md)
- [Storage and performance](docs/STORAGE_AND_PERFORMANCE.md)
- [Technique packaging](docs/TECHNIQUE_PACKAGING.md)
- [Credential recovery](docs/CREDENTIAL_RECOVERY.md)

## Build and run

A current Rust toolchain and native C/C++ build tools are required. Some Linux image and BitLocker functionality additionally builds the pinned native dependencies documented in [`docs/TSK_WORKER.md`](docs/TSK_WORKER.md).

```bash
cargo build --manifest-path apps/desktop/Cargo.toml --locked
cargo run --manifest-path apps/desktop/Cargo.toml --locked
```

The first build can take several minutes because the coordinator includes substantial native dependencies.

## Test

```bash
cargo test --manifest-path apps/desktop/Cargo.toml --locked
cargo test --manifest-path apps/api/Cargo.toml --locked
python3 scripts/techniques.py validate
```

Individual crates and techniques also carry focused unit, protocol, fixture, and coordinator tests.

## Repository layout

- `apps/desktop` — native egui/eframe desktop application and release tooling.
- `apps/api` — embedded case coordinator, storage, source adapters, and worker scheduler.
- `crates` — shared bounded parsing, recovery, and protocol libraries.
- `techniques` — isolated forensic worker packages and schemas.
- `native/tsk-bridge` — reviewed native image/BitLocker bridge and vendored dependency build definitions.
- `docs` — public architecture and operator documentation.

The historical browser workbench and launcher are legacy and are not part of the public native application release.

## Security and test fixtures

The repository contains deterministic synthetic encrypted fixtures. Their passwords, keys, certificates, and recovered values are intentionally public and compromised; never reuse them. The EFS fixture includes a synthetic RSA private key solely for a reproducible known-answer test.

Do not commit real case databases, source images, recovered secrets, generated reports, build trees, or local operational receipts.

## License

Copyright 2026 sealldeveloper. Licensed under the [GNU General Public License v3.0 only](LICENSE) (`GPL-3.0-only`). Third-party components, imported packages and fixtures retain their respective licenses and notices. See [Apache-2.0](LICENSE-APACHE) for packages marked as such in their manifests. Previously published versions retain the license under which they were released.
