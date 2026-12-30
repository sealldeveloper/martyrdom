<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/martyrdom-dark.svg">
    <img src="docs/readme/martyrdom-light.svg" width="100%" alt="Martyrdom">
  </picture>
</h1>

<p align="center">
  <strong>A native digital forensics workbench for Windows, macOS and Linux.</strong><br>
  Examine disk images locally, without Java or The Sleuth Kit.
</p>

<p align="center">
  <a href="https://github.com/sealldeveloper/martyrdom/releases"><strong>Download Martyrdom</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="apps/desktop/README.md">Desktop guide</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

> note from author: this is a slop description for now. the app is entirely vibecoded but i hate autopsy, that is the purpose of this project enjoy.

Open a disk image, directory or mobile backup and start reviewing files as Martyrdom indexes them. Follow a browser download to its target path, check the timeline and inspect the original bytes.

**[New in 1.0.6](CHANGELOG.md):** Pure-Rust VHDX/VDI/QCOW2/sparseimage containers, 14 new native filesystems (XFS, HFS/HFS+, BSD UFS1/UFS2, UDF, XISO, ReFS, SquashFS, UBI, UEFI FV, U-Boot FIT, CramFS, RomFS, JFFS2, YAFFS2, CPIO), Linux LVM2 & BSD disklabels, interactive LUKS1/LUKS2 unlock & encrypted-volume lock UI, deep multi-OS/multi-arch memory forensics, and expanded browser & firmware analysis.

## Benchmarks

**Martyrdom 1.0.4 finished the suite in 43.4 minutes. Autopsy 4.23.1 took 105.0 minutes.** That’s 59% less time with the Parity preset. With 200 techniques selected, the Full preset finished in 53.7 minutes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/benchmarks/results-dark.svg">
  <img src="docs/benchmarks/results-light.svg" width="100%" alt="Martyrdom 1.0.4 vs Autopsy 4.23.1. Geometric mean speedup: 13.83× at Parity and 10.50× on Full. Peak RAM: 229 MiB at Parity, 302 MiB on Full and 2,069 MiB for Autopsy. Full results below.">
</picture>

<details>
<summary><strong>How we measured speed, memory and artifact counts</strong></summary>

We compared the new Martyrdom 1.0.4 runs with the earlier Autopsy 4.23.1 baseline on the same disk images and Windows 11 PC (Intel Core i5-13600K, 32 GB RAM, NVMe). Each configuration ran once per image with a fresh case. Timings include startup and all worker processes.

- **Autopsy 4.23.1** (19 default modules): 105.0 minutes elapsed, 129.9 CPU minutes, 2,069 MiB peak RAM and 32,063 artifact records.
- **Martyrdom Parity** (35 techniques, 13.83× speedup): 43.4 minutes elapsed, 41.3 CPU minutes, 229 MiB peak RAM and 819,356 artifact records.
- **Martyrdom Full** (200 techniques, 10.50× speedup): 53.7 minutes elapsed, 63.2 CPU minutes, 302 MiB peak RAM and 1,956,954 artifact records.

**Why two speedup figures?** The chart gives every image equal weight by taking the geometric mean of the per-image speedups. Dividing the total elapsed times instead gives **2.42× at Parity** and **1.96× on Full** because the longest job dominates the total. Both presets finished faster than Autopsy on every image tested.

**Peak RAM** is the geometric mean of each run's highest sampled working set across the process tree. **CPU time** adds up work across cores, so it can exceed elapsed time.

**Parity** targets the same tasks as Autopsy’s default modules, not identical output. Martyrdom reported no technique failures. Some selected techniques were skipped. The tools count artifacts differently, so a higher record count does not establish accuracy.

</details>

## Quick start

[Download a release](https://github.com/sealldeveloper/martyrdom/releases) for your OS and CPU (x86-64 or ARM64). The packages include the analysis workers. On Linux, choose an AppImage, portable archive, Flatpak, DEB or RPM.

1. Select **New case**, enter a name and choose **Create case**.
2. Choose **Add data source** and select a directory or disk image you have permission to examine. Keep the default techniques and select **Add source**.
3. Open **Quick search** with <kbd>Ctrl</kbd> + <kbd>K</kbd> (<kbd>⌘</kbd> + <kbd>K</kbd> on macOS). Search for a known filename, open a result and check its metadata.
4. To run more checks, choose **Analyse** on the source. Pick **Missing techniques** or **Custom selection**, then **Start analysis**.

<details>
<summary><strong>Package verification and offline use</strong></summary>

Verify the download against the release's `SHA256SUMS`. Checksums detect corruption but do not verify publisher identity. Windows packages are unsigned. macOS builds use ad-hoc signing rather than a Developer ID certificate.

Release builds check GitHub for updates. Set `MARTYRDOM_DISABLE_UPDATE_CHECK=1` before launch to disable automatic checks. See [software updates](apps/desktop/README.md#software-updates) for details.

</details>

## Build from source

Use a current stable Rust toolchain and native C/C++ build tools. From the repository root:

```sh
cd apps/desktop
cargo run --locked
```

This builds and starts the desktop app. Analysis workers are built separately. See the [desktop build guide](apps/desktop/README.md#build-and-run), [technique packaging](docs/TECHNIQUE_PACKAGING.md) and [optional Linux BitLocker support](docs/TSK_WORKER.md).

<details>
<summary><strong>Tests and repository layout</strong></summary>

```sh
# From the repository root
(cd apps/desktop && cargo test --locked)
(cd apps/api && cargo test --locked --no-default-features)
python3 scripts/techniques.py validate
```

- [`apps/desktop`](apps/desktop) contains the native egui interface and release tooling.
- [`apps/api`](apps/api) runs the coordinator, storage and worker scheduler inside the desktop app.
- [`crates`](crates) contains shared libraries. [`techniques`](techniques) contains the analysis workers and their manifests.
- [`native/tsk-bridge`](native/tsk-bridge) provides the optional read-only `libbde` bridge for BitLocker on Linux.

Read about the [architecture](docs/ARCHITECTURE.md), [native desktop](docs/NATIVE_DESKTOP_ARCHITECTURE.md) and [storage model](docs/STORAGE_AND_PERFORMANCE.md). The legacy browser workbench and launcher are not part of the native release.

Use disposable test cases. The encrypted fixtures contain public test credentials and keys, including a synthetic RSA private key for the EFS test. Never reuse them. Keep real evidence, case databases, secrets, reports, build trees and local run logs out of Git.

</details>

<details>
<summary><strong>Release builds and cache diagnostics</strong></summary>

[Build native artifacts](.github/workflows/build-artifacts.yml) packages all six platform and architecture combinations. For comparable timings, run the same revision twice on the same branch with the default targets and `linux_bundle_run` empty. A prior Linux bundle skips compilation. Check cache hits in each job summary. Compare the same runner and architecture, including cache transfer and packaging times. Cargo timings overlap, so don't add the crate durations together.

For an offline GUI cache check, set `TEST_GUI_RELEASE=1` and run `python -B -m unittest -v test_cargo_restore.CargoRestoreTests.test_native_gui_release_cache` from `apps/desktop/scripts` on each native host. This disposable Rust fixture requires the locked `itoa` crate in Cargo's registry cache and GNU tar (`gtar` on macOS, Git for Windows tar on Windows). Confirm the test ran rather than skipped.

For a macOS packaging check, add `"verify_archives": true` to a macOS matrix entry to compare extracted archives with a serial build and inspect the mounted DMG. Leave it out of timing comparisons.

For a Linux diagnostic, add `"gui_jobs": 4` to a Linux matrix entry. This overrides the three-job limit for GUI compilation only on an exact cache hit. Compare the GUI Cargo job count, elapsed time and maximum RSS against a three-job exact hit on the same runner type. GNU time reports the largest process, not total concurrent memory.

</details>

## License

Copyright 2026 sealldeveloper. Martyrdom is licensed under [GPL-3.0-only](LICENSE). Third-party components and fixtures retain their own licenses and notices, including [Apache-2.0](LICENSE-APACHE) where specified. Previously published versions retain their original terms.
