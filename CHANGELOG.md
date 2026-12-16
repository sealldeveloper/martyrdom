# Martyrdom Desktop 1.0.1

## Start analysis

Choose **Analyse** on a data source to open Quick Start. Run the source defaults, fill coverage gaps, select all compatible techniques, or open **Custom selection** for the full Workbench.

- Search by name or ID, filter by category or selected techniques, and select or clear the visible results. Switching from a preset keeps its selection.
- Inspect a module's description, version, status and options alongside the technique list. On narrow windows, the editor moves below the list.
- Amber markers and a count identify missing or invalid settings. **Start analysis** lists every module needing attention and opens the first editor. Configure each module or go back to change the selection. No job starts until validation passes and you confirm.
- Sensitive inputs are masked. Read each module's notice about what it stores in the case and whether a run can be retried.

## Technique catalogue

The source catalogue grew from **78 to 118 technique manifests**. The 40 additions are listed below. Availability depends on source type, platform, installed workers and optional dependencies. Inclusion in the catalogue does not mean a technique runs by default.

| Area | Added techniques |
| --- | --- |
| Browsers | Chromium artifacts, Firefox artifacts, Firefox credential audit |
| Communication | AI chat history, Electron chat secrets, WhatsApp artifacts, Zoom native database |
| Mobile backups | Android ADB backup recovery, iOS backup recovery |
| Cloud storage | Google Drive, OneDrive, Dropbox |
| Development and infrastructure | Docker, Git history, VS Code history, Windows Subsystem for Linux |
| Connectivity | Bluetooth history, remote access artifacts, torrent artifacts |
| Documents and media | Office AutoRecovery, PDF revision recovery, perceptual hashing, audio transcription |
| Storage and memory | LevelDB recovery, SQLite recovery, NTFS LogFile, memory filesystem, MemProcFS |
| Windows activity | Group Policy, notifications, Phone Link, print history, shadow copies, Sticky Notes |
| Protected data | KeePass recovery, Windows account secrets, Windows credential recovery, DPAPI master keys, EFS recovery, Windows Wi-Fi recovery |

Existing techniques also received updates across Android, macOS, Linux logs, Windows activity, email, archive inspection, file identification, deleted files, browser storage, AES recovery, Volatility and YARA.

## Desktop and evidence handling

- Added evidence links, session views and Linux snapshot support. Updated Explorer navigation, artifact categories, columns, filtering and analysis progress.
- Updated memory snapshots, process inspection, comparisons and related results. Revised registry navigation, OS account views and web artifact grouping.
- Updated document and HTML viewing, hex selection, image galleries, geolocation and structured record display.
- Added BitLocker integration and updated disk image handling, AD1 catalogues, native filesystem support, ingest scheduling and memory detection.
- Expanded mobile backup, Linux keyring, Windows protected-data and chat evidence support. Updated artifact handling, case portability and the local MCP integration.

## Builds and verification

- Updated native worker packaging, build caches and release checks. Added synthetic integration fixtures and desktop workflow tests.
- Build targets: Linux, Windows and macOS on x86-64 and ARM64. Linux formats include portable archives, AppImage, Flatpak, DEB and RPM.
- Verify downloads against `SHA256SUMS`. Windows packages are unsigned. macOS packages use ad-hoc signing rather than a Developer ID signature.

[Full source comparison against the 1.0.0 source snapshot](https://github.com/sealldeveloper/martyrdom-dev/compare/c0739b2...v1.0.1)
