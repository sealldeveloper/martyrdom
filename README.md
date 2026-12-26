<div align="center">

<img src="apps/desktop/assets/martyrdom-icon.png" alt="Martyrdom logo" width="160">

# Martyrdom

A fast, cross-platform, local-first digital forensics workbench built in Rust — with **zero Sleuth Kit** and **zero JVM** dependencies.

[Downloads](https://github.com/sealldeveloper/martyrdom/releases) · [Changelog](CHANGELOG.md) · [Desktop Guide](apps/desktop/README.md) · [License](LICENSE)

</div>

> note from author: the app is vibecoded because i hate autopsy, that is the purpose of this project enjoy.

## Benchmarks: Martyrdom 1.0.4 vs. Autopsy 4.23.1

Coalesced across a 6-image multi-OS forensic corpus (`42.3 GB` total spanning FAT16, NTFS, VHD, ext4, and split E01 images) on Windows 11 (`i5-13600K`, `32 GB RAM`, NVMe) using Win32 Job Object process-tree accounting across every worker and Autopsy JVM/Solr subprocess. Martyrdom 1.0.4 ran with **zero Sleuth Kit dependencies** (`0` TSK CLI binaries, `0` `libtsk`) and **`0` failed techniques**.

<p align="center">
  <img src="docs/assets/benchmarks/benchmark-hero.png" alt="Martyrdom 1.0.4 vs Autopsy 4.23.1 Benchmark Highlights" width="100%">
</p>

| Metric (6-Image Corpus Aggregate) | Autopsy 4.23.1 (19 modules) | Martyrdom 1.0.4 Parity (35 techniques) | Martyrdom 1.0.4 Full Suite (200 techniques) |
| :--- | :---: | :---: | :---: |
| **Processing Speed (Geomean)** | `1.0×` baseline | **`13.8×` faster** *(up to `72×`)* | **`10.5×` faster** *(up to `54×`)* |
| **Small & Medium Images (5 combined)** | `6.4 min` | **`24.4 s`** (`15.7×` faster) | **`42.5 s`** (`9.1×` faster) |
| **Full 42.3 GB Corpus Total Runtime** | `105.0 min` | **`43.4 min`** (`2.4×` faster) | **`53.7 min`** (`2.0×` faster) |
| **35.5 GB Split E01 Disk Cataloging** | `244.3 s` *(TSK `tsk_loaddb`)* | **`12.7 s`** (`19.2×` faster) | **`12.7 s`** (`19.2×` faster) |
| **Peak Memory (Process-Tree RSS Geomean)** | `1.00×` baseline | **`9.0×` less RAM** (`0.11×`) | **`6.9×` less RAM** (`0.15×`) |
| **Median Memory (Process-Tree RSS Geomean)** | `1.00×` baseline | **`10.1×` less RAM** (`0.10×`) | **`7.9×` less RAM** (`0.13×`) |
| **Total CPU Work (Kernel CPU-s Geomean)** | `1.00×` baseline | **`36.5×` less CPU** (`0.03×`) | **`22.9×` less CPU** (`0.04×`) |
| **Total Disk Read I/O** | `1,616 GB` | **`343 GB`** (`4.7×` less I/O) | **`398 GB`** (`4.1×` less I/O) |
| **Extracted Forensic Artifacts** | `32k` (`31` types) | **`819k`** (`59` types · **`26×` more**) | **`1.96M`** (`119` types · **`61×` more**) |

### Processing Speed vs. Autopsy 4.23.1

<p align="center">
  <img src="docs/assets/benchmarks/benchmark-speed.png" alt="Processing Speed: Martyrdom 1.0.4 vs Autopsy 4.23.1" width="100%">
</p>

### Resource Efficiency & Forensic Depth

<p align="center">
  <img src="docs/assets/benchmarks/benchmark-efficiency.png" alt="Martyrdom 1.0.4 Performance and Resource Cost vs Autopsy 4.23.1" width="100%">
</p>

<p align="center">
  <img src="docs/assets/benchmarks/benchmark-forensic-depth.png" alt="Forensic Depth and Category Coverage: Martyrdom 1.0.4 vs Autopsy 4.23.1" width="100%">
</p>

## Overview

The supported application is the native Rust desktop in [`apps/desktop`](apps/desktop); it embeds the coordinator from [`apps/api`](apps/api) and does not require a browser, WebView, Electron, Java, Sleuth Kit, or localhost service.

> Use Martyrdom only with evidence and systems you are authorized to examine. Source evidence is treated as read-only; recovered credentials and decrypted derivatives are sensitive case material.

## What's New in 1.0.4

- **100% Zero Sleuth Kit:** Pure-Rust disk image and filesystem engine across NTFS, ext2/3/4, FAT12/16/32, exFAT, and ISO 9660 (with EWF1/E01, Split-Raw, VHD, VMDK, AD1, ZIP, and damaged/backup boot-sector recovery), plus a native `libbde`-only BitLocker bridge on Linux (`0` TSK CLI tools and `0` `libtsk` anywhere in the repo or release bundles).
- **3.1× Faster End-to-End vs. 1.0.3:** Single-pass `$MFT` cataloging (`12.7s` vs `244s` on a 35.5 GB split E01 — `19.2×` faster), zero-allocation streaming reads, unrolled MD5/SHA-1 hashing, higher multi-core scaling, and `8.4×` lower CPU & read I/O.
- **Cross-Platform Releases:** Automated native builds for Linux, Windows, and macOS on x86-64 and ARM64 (`AppImage`, `Flatpak`, `DEB`, `RPM`, Windows installer/portable ZIP, macOS DMG/ZIP) via [Build native artifacts](.github/workflows/build-artifacts.yml). See the [changelog](CHANGELOG.md) for full details.

The distributed Windows and macOS packages are currently unsigned; macOS builds use ad-hoc signing. Release builds include `SHA256SUMS` alongside each platform's packages; verify checksums before use.

## Capabilities

- Native case, source, evidence-tree, artifact, timeline, full-text search, reporting, hex/text/media/registry viewer, and bookmarking workflows.
- Pure-Rust read-only image, partition, and filesystem ingestion (raw, split-raw, E01/Ex01, VHD, VMDK, AD1, ISO, ZIP, archives, mobile backups, logical directories) with bounded readers and isolated technique workers.
- Over 200 independently packaged forensic techniques under [`techniques`](techniques) covering Windows (EVTX, `$MFT`, `$UsnJrnl`, `$LogFile`, Registry, Amcache, Shimcache, Prefetch, SRUM, Shellbags, LNK, Jump Lists, Recycle Bin, BAM/DAM), Linux & OpenWrt, macOS, Android, iOS, browsers, email, chat apps, cloud sync, media/EXIF, documents, SQLite WAL/freelist, LevelDB, and memory forensics.
- Ephemeral secret delivery for authorized recovery workflows: Chromium/Electron DPAPI & Linux keyrings, Windows Wi-Fi/Credential Manager/Vault, Signal SQLCipher, KeePass, legacy macOS Keychain, EFS, encrypted mobile backups, and bounded random-access BitLocker (`libbde` on Linux).
- Restricted/redacted handling for recovered secrets and decrypted derivatives.

### Documentation

- [Desktop guide](apps/desktop/README.md)
- [Analysis and recovery](apps/desktop/ANALYSIS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Native desktop architecture](docs/NATIVE_DESKTOP_ARCHITECTURE.md)
- [Storage and performance](docs/STORAGE_AND_PERFORMANCE.md)
- [Technique packaging](docs/TECHNIQUE_PACKAGING.md)
- [Credential recovery](docs/CREDENTIAL_RECOVERY.md)

## Build and run

A current Rust toolchain and native C/C++ build tools are required. Linux BitLocker support optionally builds the pinned `libbde` native bridge documented in [`docs/TSK_WORKER.md`](docs/TSK_WORKER.md).

```bash
cargo build --manifest-path apps/desktop/Cargo.toml --locked
cargo run --manifest-path apps/desktop/Cargo.toml --locked
```

The first build can take several minutes because the coordinator includes substantial native dependencies.

## Test

```bash
cargo test --manifest-path apps/desktop/Cargo.toml --locked
cargo test --manifest-path apps/api/Cargo.toml --no-default-features --locked
python3 scripts/techniques.py validate
```

## Repository layout

- `apps/desktop` — native egui/eframe desktop application and release packaging tooling.
- `apps/api` — embedded case coordinator, pure-Rust disk/filesystem engine, storage, and worker scheduler.
- `crates` — shared bounded parsing, recovery, and protocol libraries.
- `techniques` — isolated forensic worker packages and schemas.
- `native/tsk-bridge` — reviewed read-only `libbde` BitLocker bridge and vendored dependency build definitions.
- `docs` — architecture, benchmark assets, and operator documentation.

The historical browser workbench and launcher are legacy and are not part of the public native application release.

## Security and test fixtures

The repository contains deterministic synthetic encrypted fixtures. Their passwords, keys, certificates, and recovered values are intentionally public and compromised; never reuse them. The EFS fixture includes a synthetic RSA private key solely for a reproducible known-answer test.

Do not commit real case databases, source images, recovered secrets, generated reports, build trees, or local operational receipts.

## License

Copyright 2026 sealldeveloper. Licensed under the [GNU General Public License v3.0 only](LICENSE) (`GPL-3.0-only`). Third-party components, imported packages and fixtures retain their respective licenses and notices. See [Apache-2.0](LICENSE-APACHE) for packages marked as such in their manifests. Previously published versions retain the license under which they were released.
