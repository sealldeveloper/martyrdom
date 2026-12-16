# Martyrdom Desktop 1.0.1

Changes since the public [1.0.0 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.0).

## Start analysis

Select **Analyse** on a data source to open Quick Start. Run the source defaults, fill gaps in coverage, run all compatible techniques, or open **Custom selection** for the full Workbench.

- Search by name or ID, filter by category or selection, and select or clear visible results. Switching from a preset keeps its selection.
- Inspect the selected module's description, version, status and settings together. On narrow windows the editor moves below the list.
- Amber markers and a count identify missing or invalid settings. **Start analysis** lists the affected modules and opens the first editor. Configure each module or go back to change the selection. No job starts until validation passes and you confirm.
- Optional inputs remain optional. For example, AES key and IV fields can both be left blank. Sensitive inputs are masked; each module explains how supplied values affect a run.

## Evidence views and desktop updates

- Added activity sessions, browser download evidence links and cross-device correlations.
- Improved progress reporting, live ingestion responsiveness, navigation and large result views. Updated gallery, geolocation, document viewing and artifact display.
- Added native update prompts and confirmation before downloading. The updater checks package size and SHA-256 against the official release and preserves AppImage and Windows installer checks.

## 26 new techniques

The catalogue grew from 93 to **119 manifests**, including one metadata-only example. The packaged desktop includes 118 worker programs. Availability depends on source type, platform, installed components and optional dependencies.

| Area | Additions |
| --- | --- |
| Communication | AI chat history, WhatsApp artifacts, Zoom native database |
| Cloud services | Cloud client configuration and indexed metadata, Google Drive, OneDrive, Dropbox |
| Developer environments | Docker, Git history, VS Code history, Windows Subsystem for Linux |
| Connectivity | Bluetooth history, remote access artifacts, torrent artifacts |
| Documents and media | Office AutoRecovery, PDF revision recovery, perceptual hashing, audio transcription |
| Storage | LevelDB recovery, SQLite recovery, NTFS LogFile |
| Windows activity | Notifications, Phone Link, print history, shadow copies, Sticky Notes |

## Existing techniques and platform support

- Expanded browser recognition to Arc, Opera GX, Yandex Browser, Firefox-family profiles, SeaMonkey and Pale Moon. Improved browser extension packages, state and local storage handling.
- Refined macOS FSEvents disk-log parsing and VMware snapshot metadata inventory. Updated Windows Wi-Fi evidence handling and protected-data configuration.
- Retained Windows file identity checks, macOS filesystem portability fixes and dependency security updates for ZIP, RSA and Tantivy.
- Updated the project's licensing to GPL-3.0-only. Imported components retain their notices and licenses. Previously published versions retain their original terms.

## Distribution

- Updated native builds for Linux, Windows and macOS on x86-64 and ARM64, including Windows installer and icon checks, Linux packaging, worker validation, build diagnostics and Cargo cache compatibility.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.0...v1.0.1)
