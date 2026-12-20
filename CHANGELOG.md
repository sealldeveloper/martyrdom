# Martyrdom Desktop 1.0.3

Changes since the public [1.0.2 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.2).

## Multi-image workflow, source groups, and Compare workbench

- **Multi-image import and analysis:** Add multiple disk images in a single dialog (multi-file picker, "+ Add more images...", and multi-file drag-and-drop) and run analysis across multiple ready sources at once via **Analyse all** or the **Target sources** multi-select card in Run Analysis. Default concurrent ingest jobs increased from 2 to 4.
- **Named Source Groups and split Artifacts view:** Create persisted source groups in the Data sources sidebar (for example, `Time 0` vs `Time Final`), filter Files and Artifacts by group, analyse a group, or send a group directly to Compare. Added a **Combined | Split by image | Split by group** toolbar toggle in Artifacts with collapsible per-image and per-group cards.
- **DuckDB Image and Group Compare workbench:** Added a dedicated **Compare** tab comparing any baseline set of images/groups against any target set across files (added, modified, removed) and artifacts (per-artifact-type deltas and record diffs) with direct jumps to baseline or target files in Source Explorer.

## Query workbench, Event Logs, and disk image formats

- **BloodHound-style Cypher Query workbench:** Added a **Query** tab with interactive **Graph** and **Table** views running on an isolated `martyrdom-cypher` worker thread so investigators can traverse and filter ingested entities, files, accounts, and artifacts without blocking the UI.
- **Fast Event Log search and filtering:** Added Event ID quick-filter chips and structured Event Log filters backed by an isolated `martyrdom-artifacts` worker thread with superseded-request skipping so rapid filtering stays responsive on multi-million-row cases.
- **Xbox and ZIP disk image support:** Added pure-Rust Original Xbox (`FATX`) and Xbox 360 (`XTAF`) disk image cataloging and content reading, plus support for ZIP-packaged disk images and multipart ingest progress.

## Native C ABI and live ABI session bridge

- **Complete C ABI (`libmartyrdom`):** Extracted shared workbench logic into `martyrdom-workbench` and shipped `martyrdom-ffi` with 153 C ABI symbols covering cases, sources, files, artifacts, accounts, registry, memory, previews, search, comparison, cancellation, typed errors, pull/push event streams, C++17 RAII headers, and a Python driver (`crates/martyrdom-ffi/python/martyrdom_abi.py`).
- **Authenticated live desktop ABI session:** Replaced the legacy desktop MCP transport with an opt-in, session-token-authenticated loopback IPC bridge (**More > ABI session**) allowing trusted local workers to inspect and drive the running desktop's in-process core without opening a second workspace or HTTP server. Secret reveal and recovery remain disabled unless explicitly enabled for the session.

## Performance, streaming engine, and stability

- **Direct in-process EWF/Raw/NTFS reader:** Implemented direct in-process EWF (`zlib-rs` SIMD decompression with chunk deduplication), Raw, and NTFS readers (including MFT locality sorting, LZNT1 decompression, attribute-list fallback, hardlink deduplication, direct deleted-file recovery, and direct raw block extraction eliminating external `blkcat` spawns).
- **Hybrid streaming execution and fast waves:** Fixed O(N^2) TSK catalog scans with O(1) preloaded lookups, shipped a hybrid streaming execution engine with lazy worker spawning, isolated slow/high-volume external workers (`HeavyExternal` wave) so fast forensic triage techniques never stall behind multi-hour tasks, and moved high-volume analyzers (`hash.lookup`, `malware.scanner`, `image.perceptual`, `encryption.detection`, `picture.analyzer`, `steganography`) in-process with zero-temp-file in-memory hashing and typing.
- **Restart-resume with preserved timing:** Analysis runs interrupted by app shutdown or crash now pause cleanly on exit and automatically resume on next launch while preserving elapsed timing, completed sibling techniques, and exact-once per-input checkpoints.
- **Fast startup, cancellation, and DuckDB reliability:** Capped DuckDB memory and raised checkpoint thresholds, dropped secondary artifact ART indexes, fixed duplicate-key DuckDB crashes and Windows E01/SQLite contention, fixed a startup compaction bug that needlessly copied multi-GB dense live `analytics.duckdb` databases on every app reopen (blocking the case list for 30+ seconds), added transient lock-retry on fast close-and-reopen, added resilient case-open error recovery with Retry, and eliminated scan-cancellation UI freezes by routing job control onto a dedicated non-blocking thread, stopping streaming waves immediately on cancel, and batching DuckDB cleanup to skip 0-artifact runs.
- **Single-instance workspace UI:** Opening a second instance against an active workspace now shows a non-intrusive **Workspace in use** screen with a Retry action instead of failing into a raw lock error.
- **Preflight and reliability fixes:** Added backend pre-checks for PhotoRec, audio/VSS, and derived-file archive recovery; lifted process-lifetime 16-64 MiB `MAX_OUTPUT` worker caps across streaming techniques so large disk images never abort mid-run; and fixed Windows stack overflows and DPAPI config failures.

## Desktop UI and usability improvements

- **Refreshed Geolocation view:** Redesigned the Geolocation tab with an offline continent schematic map, columnar Locations table, and structured `geo.location` artifact columns (`Location | Coordinates | Kind | Timestamp | Source`).
- **Live import and progress controls:** Fixed live disk-image imports skipping selected techniques, added a multi-option **Retry / Re-run** menu in the progress detail pane (retry failed, restart same scan, etc.), added a multicoloured segmented stage progress bar with live elapsed timers and stabilized ETA calculation, and added per-technique cancel/defer actions and failed-source deletion.
- **Navigation and evidence review:** Added middle-mouse hold-and-drag autoscroll across scrolled views, wired **Open source file** to jump straight into Source Explorer with the containing folder expanded and file selected, moved OS Accounts to a non-blocking worker thread with left-aligned uncensor toggle and always-visible copy icon, preserved full uncensored URLs/paths/shell commands across 17 workers, kept revealed secrets visible across live refreshes, and added SQLite Explorer and Login password views.
- **Windows installer:** Always displays the install directory picker and supports custom drives and paths, verified by CI relocation smoke tests.

## 71 new forensic and offline recovery techniques

The catalogue grew from 135 to **206 manifests**, including one metadata-only example. The packaged desktop includes **205 worker programs**. Availability depends on source type, platform, installed components, and optional dependencies.

| Area | Additions |
| --- | --- |
| Fast forensic triage | Binary header and suspicious filename triage (`PE`/`ELF`/`Mach-O`), Windows fast triage (Everything, RDP, startup, `.url`), Windows 11 Notepad TabState, Windows Snipping Tool / ScreenSketch, Editor sessions (VS Code, Notepad++, Sublime, Vim), Hypervisor configs (VMware, VirtualBox, libvirt, Hyper-V), macOS recent items / Dock / Spotlight / Homebrew, Media player history (VLC, mpv, Photos), Network hosts / firewall / tunnel configs, Server and service configs (IIS, Apache, Nginx, sshd, sudoers) |
| Offline password, vault, and key recovery | Bitwarden, 1Password, KeePass/Password Safe (`pwsafe`), Tier-2 password managers, Desktop crypto wallets, Cloud vault recovery, Authenticator backup recovery, Mail client credentials, Terminal/SFTP/WinSCP/FileZilla/mRemoteNG/RDCMan/rclone credentials, CLI and DevOps secrets, Database client credentials, Enterprise VPN/RMM credentials, Windows PowerShell credentials, Windows EFS, Windows WireGuard, SSH/PGP key audit, Volume encryption headers |
| Archive, document, and container recovery | ZIP (`archive-password-recovery`), 7-Zip, Office document password recovery, PDF password recovery, Encrypted backup containers (RAR5, Age, AESCrypt, Restic, Borg), Apple DMG recovery, Apple Notes recovery, Dropbox `.dbx` recovery, OneDrive ODL recovery, Encrypted notes/chat recovery, Telegram `tdata` recovery, WhatsApp `.crypt` recovery, Zoom decrypted parser |
| OS artifacts (Windows, macOS, Linux) | Windows BITS, Cryptnet URL cache, Defender Quarantine, PCA/WER, PowerShell history, RDP bitmap cache, WMI repository, Outlook autocomplete, OneNote artifacts; macOS Spotlight, macOS Unified Logs; Linux `auditd`, Linux shell and SSH history |
| Apps, developer tools, network, and media | AI IDE artifacts, JetBrains IDE artifacts, API client artifacts, Live chat caches, Teams v2 artifacts, Notes apps artifacts, Gaming artifacts, Location and fitness artifacts, VPN client artifacts, RMM/VNC artifacts, Network capture artifacts, Web server and container logs, Steganography analysis |

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64 with all 205 packaged workers, updated GUI Cargo cache keys, and fixed CI package inventory discovery.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.2...v1.0.3)
